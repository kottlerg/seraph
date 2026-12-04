// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/log_lint.rs

//! The log message lint of the lint pass of `cargo xtask build`: the properties
//! of docs/coding-standards.md § Log Messages that a log call's format literal shows by itself,
//! checked in every Rust source file of the tree.
//!
//! The lint reads the first string literal of each log call ([`LOG_MACROS`] and the functions
//! [`log_function`] names), after a leading level (`warn:`), and reports each [`Property`] it
//! breaks. What a message
//! says (one event, no explanation, a value's unit, the same words for one event, its level)
//! needs a reader, and review judges it.
//!
//! A call whose literal must break a property (a line a check matches, which changes only with its
//! check) carries an allow comment on the line right above it, as a lint suppression does
//! (docs/coding-standards.md § E):
//! `// log-lint: allow(<property>[, <property>]) <rationale>`. An allow that suppresses
//! nothing, names no known property or gives no rationale is itself reported.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Context as _, Result, bail};

/// The macros whose first string literal is a log message: std's `log!` and the
/// kernel's print macros.
const LOG_MACROS: [&str; 8] = [
    "log",
    "kprintln",
    "kprintln_fault",
    "kprintln_serial",
    "kprintln_direct",
    "kprintln_nmi",
    "dump_println",
    "dump_serial",
];

/// The level keywords a log call can lead with (services/logd/docs/ipc-interface.md § Levels).
const LEVELS: [&str; 8] = [
    "emergency",
    "alert",
    "critical",
    "error",
    "warn",
    "notice",
    "info",
    "debug",
];

/// The levels from emergency to warn, at which a message drops a leading `FAILED`.
const SEVERE_LEVELS: [&str; 5] = ["emergency", "alert", "critical", "error", "warn"];

/// The words that, at a message's start before a colon, repeat its level.
const LEVEL_WORDS: [&str; 9] = [
    "emergency",
    "alert",
    "critical",
    "error",
    "warning",
    "warn",
    "notice",
    "info",
    "debug",
];

/// The abbreviations that introduce an explanation or a list of examples.
const EXPLANATION_MARKS: [&str; 3] = ["etc.", "e.g.", "i.e."];

/// The prefix of an allow comment's text, after `//`.
const ALLOW_PREFIX: &str = "log-lint:";

/// A mechanical property of docs/coding-standards.md § Log Messages that a message breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Property
{
    /// It ends with a period or an exclamation mark.
    TrailingPunctuation,
    /// It carries `etc.`, `e.g.` or `i.e.`.
    Explanation,
    /// It starts with its level as a word (`error:`), or with `FAILED` at a level from
    /// emergency to warn.
    LevelWord,
    /// It starts with the sender's own name and a colon.
    SenderName,
    /// It gives a value in hexadecimal without `0x`.
    HexPrefix,
    /// Its first word is capitalised.
    Capitalised,
}

impl Property
{
    const ALL: [Self; 6] = [
        Self::TrailingPunctuation,
        Self::Explanation,
        Self::LevelWord,
        Self::SenderName,
        Self::HexPrefix,
        Self::Capitalised,
    ];

    /// The name an allow comment gives the property.
    const fn id(self) -> &'static str
    {
        match self
        {
            Self::TrailingPunctuation => "trailing-punctuation",
            Self::Explanation => "explanation",
            Self::LevelWord => "level-word",
            Self::SenderName => "sender-name",
            Self::HexPrefix => "hex-prefix",
            Self::Capitalised => "capitalised",
        }
    }

    fn from_id(id: &str) -> Option<Self>
    {
        Self::ALL.into_iter().find(|p| p.id() == id)
    }

    /// What a message that breaks the property does.
    const fn what(self) -> &'static str
    {
        match self
        {
            Self::TrailingPunctuation => "ends with a period or an exclamation mark",
            Self::Explanation => "carries `etc.`, `e.g.` or `i.e.`",
            Self::LevelWord => "starts with its level as a word",
            Self::SenderName => "starts with the sender's own name",
            Self::HexPrefix => "gives a hexadecimal value without `0x`",
            Self::Capitalised => "starts with a capitalised word",
        }
    }

    /// Whether `text`, a message logged at `level` by a crate named by one of
    /// `names`, breaks the property.
    fn broken_by(self, text: &str, level: Option<&str>, names: &[String]) -> bool
    {
        match self
        {
            Self::TrailingPunctuation => ends_in_punctuation(text),
            Self::Explanation => carries_explanation_mark(text),
            Self::LevelWord => leads_with_level_word(text, level),
            Self::SenderName => leads_with_name(text, names),
            Self::HexPrefix => has_bare_hex(text),
            Self::Capitalised => leads_capitalised(text),
        }
    }
}

/// What the lint reports at a line.
#[derive(Debug, PartialEq, Eq)]
enum Finding
{
    /// A log message breaks a property no allow comment names.
    Breaks(Property),
    /// An allow comment names a property its call does not break, or stands above no call.
    UnusedAllow(Property),
    /// An allow comment names an unknown property.
    UnknownProperty(String),
    /// An allow comment gives no rationale, or no property list.
    MalformedAllow,
}

impl fmt::Display for Finding
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self
        {
            Self::Breaks(p) => write!(f, "log message {} [{}]", p.what(), p.id()),
            Self::UnusedAllow(p) => write!(f, "log-lint allow of `{}` suppresses nothing", p.id()),
            Self::UnknownProperty(id) => write!(f, "log-lint allow names unknown property `{id}`"),
            Self::MalformedAllow =>
            {
                write!(
                    f,
                    "log-lint allow is not `// log-lint: allow(<property>, ...) <rationale>`"
                )
            }
        }
    }
}

/// A finding and the 1-based line it is reported at.
#[derive(Debug, PartialEq, Eq)]
struct Report
{
    line: usize,
    finding: Finding,
}

/// An allow comment: its line and the properties it names.
#[derive(Debug)]
struct Allow
{
    line: usize,
    properties: Vec<Property>,
}

/// A log call: the line of its macro or function name, its level keyword when it gives one, the
/// source text of its first string literal, and the allow comments above it.
#[derive(Debug)]
struct Call
{
    line: usize,
    level: Option<String>,
    text: String,
    allows: Vec<Allow>,
}

// ── Message properties ──────────────────────────────────────────────────────

/// Whether `text` ends, before any trailing `\n` escapes and spaces, with `.` or `!`.
fn ends_in_punctuation(text: &str) -> bool
{
    let mut rest = text.trim_end();
    while let Some(shorter) = rest.strip_suffix("\\n")
    {
        rest = shorter.trim_end();
    }
    rest.ends_with('.') || rest.ends_with('!')
}

/// Whether a word of `text` starts with one of [`EXPLANATION_MARKS`].
fn carries_explanation_mark(text: &str) -> bool
{
    text.split(|c: char| c.is_whitespace() || c == '(')
        .map(str::to_ascii_lowercase)
        .any(|word| EXPLANATION_MARKS.iter().any(|mark| word.starts_with(mark)))
}

/// Whether `text` starts with a level word and a colon, or, at a level from emergency to
/// warn, with `FAILED`.
fn leads_with_level_word(text: &str, level: Option<&str>) -> bool
{
    let text = text.trim_start();
    let lower = text.to_ascii_lowercase();
    let word = LEVEL_WORDS.iter().any(|w| {
        lower
            .strip_prefix(w)
            .is_some_and(|rest| rest.starts_with(':'))
    });
    let failed = text.starts_with("FAILED") && level.is_some_and(|l| SEVERE_LEVELS.contains(&l));
    word || failed
}

/// Whether `text` starts with one of `names` and a colon.
fn leads_with_name(text: &str, names: &[String]) -> bool
{
    let text = text.trim_start();
    names.iter().any(|name| {
        text.strip_prefix(name.as_str())
            .is_some_and(|rest| rest.starts_with(':'))
    })
}

/// Whether `text` has a hexadecimal placeholder (`{:x}`, `{v:08X}`) that neither carries the
/// `#` flag nor follows `0x` in the literal. `{{` is an escaped brace and `{:x?}` debug
/// output, neither a placeholder of a hexadecimal value. Hexadecimal placeholders joined by `:`
/// (`{:04x}:{:02x}`) write a PCI location or a vendor and device id in their own notation, which
/// takes no `0x`.
fn has_bare_hex(text: &str) -> bool
{
    let mut before = String::new();
    // Whether each hexadecimal placeholder so far is bare, and whether it is joined to the one
    // before it by `:`.
    let mut placeholders: Vec<(bool, bool)> = Vec::new();
    // The length of `before` just past the last hexadecimal placeholder.
    let mut last_hex_end = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next()
    {
        if c != '{'
        {
            before.push(c);
            continue;
        }
        if chars.peek() == Some(&'{')
        {
            chars.next();
            before.push_str("{{");
            continue;
        }
        let spec: String = chars.by_ref().take_while(|&c| c != '}').collect();
        let format = spec.split_once(':').map_or("", |(_, format)| format);
        if format.ends_with('x') || format.ends_with('X')
        {
            let prefixed = before.ends_with("0x") || before.ends_with("0X");
            let joined =
                before.ends_with(':') && last_hex_end == Some(before.len().saturating_sub(1));
            placeholders.push((!format.contains('#') && !prefixed, joined));
            before.push('{');
            before.push_str(&spec);
            before.push('}');
            last_hex_end = Some(before.len());
            continue;
        }
        before.push('{');
        before.push_str(&spec);
        before.push('}');
    }
    let next_joined = placeholders
        .iter()
        .skip(1)
        .map(|&(_, joined)| joined)
        .chain([false]);
    placeholders
        .iter()
        .zip(next_joined)
        .any(|(&(bare, joined), next_joined)| bare && !joined && !next_joined)
}

/// Whether the first word of `text` is capitalised: an upper-case letter followed only by
/// lower-case ones. An all-capitals word (an acronym, a marker), a word with an upper-case letter
/// past its first (a type name), and a word that runs on into `_`, a digit, `<` or `::` (an
/// identifier, an AML operator such as `Notify(`) are not; a single upper-case letter is only when
/// a space follows it (an article).
fn leads_capitalised(text: &str) -> bool
{
    let text = text.trim_start();
    let word: String = text.chars().take_while(char::is_ascii_alphabetic).collect();
    let next = text.chars().nth(word.chars().count());
    let mut letters = word.chars();
    let Some(first) = letters.next()
    else
    {
        return false;
    };
    let rest: String = letters.collect();
    if !first.is_ascii_uppercase() || !rest.chars().all(|c| c.is_ascii_lowercase())
    {
        return false;
    }
    if rest.is_empty()
    {
        return next == Some(' ');
    }
    let after = text
        .chars()
        .skip(word.chars().count())
        .take(2)
        .collect::<String>();
    let identifier =
        next.is_some_and(|c| matches!(c, '_' | '<' | '(') || c.is_ascii_digit()) || after == "::";
    !identifier
}

// ── Source scanning ─────────────────────────────────────────────────────────

/// A position in a source file's characters, with its 1-based line.
struct Cursor
{
    chars: Vec<char>,
    pos: usize,
    line: usize,
}

impl Cursor
{
    fn new(src: &str) -> Self
    {
        Self {
            chars: src.chars().collect(),
            pos: 0,
            line: 1,
        }
    }

    fn peek(&self, ahead: usize) -> Option<char>
    {
        self.chars.get(self.pos.saturating_add(ahead)).copied()
    }

    fn bump(&mut self) -> Option<char>
    {
        let c = self.peek(0)?;
        self.pos = self.pos.saturating_add(1);
        if c == '\n'
        {
            self.line = self.line.saturating_add(1);
        }
        Some(c)
    }

    /// Consumes `c` when it is at the cursor; whether it was.
    fn eat(&mut self, c: char) -> bool
    {
        let here = self.peek(0) == Some(c);
        if here
        {
            self.bump();
        }
        here
    }

    fn starts_with(&self, s: &str) -> bool
    {
        s.chars().enumerate().all(|(i, c)| self.peek(i) == Some(c))
    }

    fn skip(&mut self, n: usize)
    {
        for _ in 0..n
        {
            self.bump();
        }
    }

    /// The text of a line comment, the cursor past its `//`; leaves the cursor at its newline.
    fn line_comment(&mut self) -> String
    {
        let mut body = String::new();
        while let Some(c) = self.peek(0)
        {
            if c == '\n'
            {
                break;
            }
            body.push(c);
            self.bump();
        }
        body
    }

    /// Skips a block comment, nested ones included, the cursor past its `/*`.
    fn block_comment(&mut self)
    {
        let mut depth = 1usize;
        while depth > 0 && self.peek(0).is_some()
        {
            if self.starts_with("/*")
            {
                self.skip(2);
                depth = depth.saturating_add(1);
            }
            else if self.starts_with("*/")
            {
                self.skip(2);
                depth = depth.saturating_sub(1);
            }
            else
            {
                self.bump();
            }
        }
    }

    /// Skips whitespace and comments.
    fn skip_trivia(&mut self)
    {
        loop
        {
            if self.peek(0).is_some_and(char::is_whitespace)
            {
                self.bump();
            }
            else if self.starts_with("//")
            {
                self.skip(2);
                self.line_comment();
            }
            else if self.starts_with("/*")
            {
                self.skip(2);
                self.block_comment();
            }
            else
            {
                return;
            }
        }
    }

    /// The length of a string literal's prefix (`b`, `c`, `r` and its hashes) and its hash
    /// count, when one starts at the cursor, its raw form marked by `Some` hashes.
    fn literal_start(&self) -> Option<(usize, Option<usize>)>
    {
        let mut at = 0usize;
        if matches!(self.peek(at), Some('b' | 'c'))
        {
            at = at.saturating_add(1);
        }
        let mut hashes = None;
        if self.peek(at) == Some('r')
        {
            at = at.saturating_add(1);
            let mut count = 0usize;
            while self.peek(at) == Some('#')
            {
                at = at.saturating_add(1);
                count = count.saturating_add(1);
            }
            hashes = Some(count);
        }
        (self.peek(at) == Some('"')).then_some((at, hashes))
    }

    /// Reads a string literal that starts at the cursor ([`Cursor::literal_start`]), returning
    /// its source text between the quotes, escapes as written.
    fn string_literal(&mut self, prefix: usize, hashes: Option<usize>) -> String
    {
        self.skip(prefix.saturating_add(1));
        let mut text = String::new();
        let raw_hashes = hashes.unwrap_or(0);
        while let Some(c) = self.bump()
        {
            if c == '"' && (0..raw_hashes).all(|i| self.peek(i) == Some('#'))
            {
                self.skip(raw_hashes);
                return text;
            }
            text.push(c);
            if c == '\\'
                && hashes.is_none()
                && let Some(escaped) = self.bump()
            {
                text.push(escaped);
            }
        }
        text
    }

    /// Skips a character literal or a lifetime, the cursor at its quote.
    fn char_or_lifetime(&mut self)
    {
        self.bump();
        if self.peek(0) == Some('\\')
        {
            self.skip(2);
            while let Some(c) = self.bump()
            {
                if c == '\''
                {
                    return;
                }
            }
        }
        else if self.peek(1) == Some('\'')
        {
            self.skip(2);
        }
    }

    /// Skips one call argument and the comma after it: up to the first `,` outside brackets, or to
    /// the call's closing bracket, which it leaves unconsumed.
    fn skip_argument(&mut self)
    {
        let mut depth = 0usize;
        while let Some(c) = self.peek(0)
        {
            if depth == 0 && matches!(c, ',' | ')' | ']' | '}')
            {
                if c == ','
                {
                    self.bump();
                }
                return;
            }
            if let Some((prefix, hashes)) = self.literal_start()
            {
                self.string_literal(prefix, hashes);
                continue;
            }
            if matches!(c, '(' | '[' | '{')
            {
                depth = depth.saturating_add(1);
            }
            else if matches!(c, ')' | ']' | '}')
            {
                depth = depth.saturating_sub(1);
            }
            self.bump();
        }
    }

    fn identifier(&mut self) -> String
    {
        let mut ident = String::new();
        while let Some(c) = self.peek(0).filter(|&c| c == '_' || c.is_alphanumeric())
        {
            ident.push(c);
            self.bump();
        }
        ident
    }

    /// Consumes what opens `wrap` around a message: `&[` for a slice, a path to `format_args`
    /// and its `!(` for a `format_args!`. Whether it was there; the cursor is left past what it
    /// read.
    fn open_wrap(&mut self, wrap: Wrap) -> bool
    {
        match wrap
        {
            Wrap::Bare => true,
            Wrap::Slice =>
            {
                if self.peek(0) != Some('&')
                {
                    return false;
                }
                self.bump();
                self.skip_trivia();
                self.eat('[')
            }
            Wrap::FormatArgs =>
            {
                let mut last = String::new();
                loop
                {
                    if self.starts_with("::")
                    {
                        self.skip(2);
                    }
                    let ident = self.identifier();
                    if ident.is_empty()
                    {
                        break;
                    }
                    last = ident;
                    if !self.starts_with("::")
                    {
                        break;
                    }
                }
                if last != "format_args" || self.peek(0) != Some('!')
                {
                    return false;
                }
                self.bump();
                self.skip_trivia();
                self.eat('(')
            }
        }
    }

    /// The level a log call's arguments start with: a level keyword, consumed with its colon
    /// (`warn:`), or a level constant ([`Self::level_constant`]); `None`, the cursor unmoved,
    /// when they start with neither.
    fn level(&mut self) -> Option<String>
    {
        let (pos, line) = (self.pos, self.line);
        let ident = self.identifier();
        self.skip_trivia();
        if LEVELS.contains(&ident.as_str())
            && self.peek(0) == Some(':')
            && self.peek(1) != Some(':')
        {
            self.bump();
            return Some(ident);
        }
        self.pos = pos;
        self.line = line;
        self.level_constant()
    }

    /// The level of a first argument that is an `ipc::stream_labels::LEVEL_*` constant, by a
    /// path or bare (`LEVEL_WARN`), consumed with the comma after it, as its keyword; `None`,
    /// the cursor unmoved, for any other first argument.
    fn level_constant(&mut self) -> Option<String>
    {
        let (pos, line) = (self.pos, self.line);
        let mut last = String::new();
        loop
        {
            let ident = self.identifier();
            if ident.is_empty()
            {
                break;
            }
            last = ident;
            if !self.starts_with("::")
            {
                break;
            }
            self.skip(2);
        }
        self.skip_trivia();
        let level = last
            .strip_prefix("LEVEL_")
            .map(str::to_ascii_lowercase)
            .filter(|level| LEVELS.contains(&level.as_str()));
        if let Some(level) = level
            && self.eat(',')
        {
            return Some(level);
        }
        self.pos = pos;
        self.line = line;
        None
    }
}

/// Whether a source file calls init's `log` by its bare name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BareLog
{
    /// The file imports `log` from a `logging` module, or defines `fn log(`.
    Logging,
    /// It does neither, so a bare `log(` is some other function.
    Other,
}

impl BareLog
{
    fn of(src: &str) -> Self
    {
        let imported = src.split("logging::").skip(1).any(|rest| {
            rest.split_once(';').is_some_and(|(items, _)| {
                items
                    .split([',', '{', '}'])
                    .any(|item| item.trim() == "log")
            })
        });
        if imported || src.contains("fn log(")
        {
            Self::Logging
        }
        else
        {
            Self::Other
        }
    }
}

/// What stands around a log function's message: the literal itself, the first element of a slice
/// (`&[b"…", …]`), or the literal of a `format_args!`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wrap
{
    Bare,
    Slice,
    FormatArgs,
}

/// Where a log function's message stands: the number of arguments before it, and what wraps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MessageArg
{
    before: usize,
    wrap: Wrap,
}

impl MessageArg
{
    const fn at(before: usize, wrap: Wrap) -> Self
    {
        Self { before, wrap }
    }
}

/// Where the message stands when `name`, qualified by the path segment `qualifier`, is a log
/// function: init's `logging::log` (bare where [`BareLog::Logging`]), its `log_fmt`, whose message
/// is a `format_args!`, and `log_parts` (the first part), each after its level constant
/// ([`Cursor::level_constant`]), ktest's `crate::log` (bare where [`BareLog::Logging`]),
/// `log_u64` and `log_version` (the prefix) and `log_args`, whose message is a `format_args!`
/// (no other crate defines a function by these names at its root), logd's `self_log` and
/// `retain_own` (after its level), the
/// `fatal` of the kernel and of logd, and std's `__emit` and `__emit_at` (after its level), whose
/// message is a `format_args!`; `None` for any other function.
fn log_function(qualifier: Option<&str>, name: &str, bare_log: BareLog) -> Option<MessageArg>
{
    match name
    {
        "log" if matches!(qualifier, Some("logging" | "crate")) =>
        {
            Some(MessageArg::at(0, Wrap::Bare))
        }
        "log" if qualifier.is_none() && bare_log == BareLog::Logging =>
        {
            Some(MessageArg::at(0, Wrap::Bare))
        }
        "self_log" | "fatal" | "log_u64" | "log_version" => Some(MessageArg::at(0, Wrap::Bare)),
        "retain_own" => Some(MessageArg::at(1, Wrap::Bare)),
        "log_parts" => Some(MessageArg::at(0, Wrap::Slice)),
        "__emit" | "log_fmt" | "log_args" => Some(MessageArg::at(0, Wrap::FormatArgs)),
        "__emit_at" => Some(MessageArg::at(1, Wrap::FormatArgs)),
        _ => None,
    }
}

/// The allow comments of the comment block being read, the line it last reached, and the first
/// line after it that holds code.
#[derive(Default)]
struct AllowBlock
{
    last_line: usize,
    first_code_line: Option<usize>,
    allows: Vec<Allow>,
}

impl AllowBlock
{
    /// Takes a line comment's text at `line`. A comment that does not continue the block
    /// starts a new one; the allows of the block it ends stood above no call and are reported.
    fn comment(&mut self, line: usize, body: &str, reports: &mut Vec<Report>)
    {
        let next = self.last_line.saturating_add(1) == line || self.last_line == line;
        if !next || self.first_code_line.is_some()
        {
            self.abandon(reports);
            self.first_code_line = None;
        }
        self.last_line = line;
        if let Some(text) = body.trim_start().strip_prefix(ALLOW_PREFIX)
            && let Some(allow) = parse_allow(line, text, reports)
        {
            self.allows.push(allow);
        }
    }

    /// Notes a token of code at `line`.
    fn code(&mut self, line: usize)
    {
        if self.first_code_line.is_none()
        {
            self.first_code_line = Some(line);
        }
    }

    /// The allows of a block that ends on the line above `line`, taken for a call there: only
    /// when no code stands between the block and the call's line.
    fn take_for(&mut self, line: usize) -> Vec<Allow>
    {
        let no_code_between = self.first_code_line.is_none_or(|code| code == line);
        if self.last_line.saturating_add(1) == line && no_code_between
        {
            std::mem::take(&mut self.allows)
        }
        else
        {
            Vec::new()
        }
    }

    /// Reports each property of the block's remaining allows as suppressing nothing.
    fn abandon(&mut self, reports: &mut Vec<Report>)
    {
        for allow in self.allows.drain(..)
        {
            for property in allow.properties
            {
                reports.push(Report {
                    line: allow.line,
                    finding: Finding::UnusedAllow(property),
                });
            }
        }
    }
}

/// Parses an allow comment's text after [`ALLOW_PREFIX`]: `allow(<ids>) <rationale>`.
/// Reports a malformed comment and each unknown property; returns the known properties.
fn parse_allow(line: usize, text: &str, reports: &mut Vec<Report>) -> Option<Allow>
{
    let parsed = text
        .trim_start()
        .strip_prefix("allow(")
        .and_then(|rest| rest.split_once(')'))
        .filter(|(_, rationale)| !rationale.trim().is_empty());
    let Some((ids, _)) = parsed
    else
    {
        reports.push(Report {
            line,
            finding: Finding::MalformedAllow,
        });
        return None;
    };
    let mut properties = Vec::new();
    for id in ids.split(',').map(str::trim)
    {
        match Property::from_id(id)
        {
            Some(property) => properties.push(property),
            None => reports.push(Report {
                line,
                finding: Finding::UnknownProperty(id.to_string()),
            }),
        }
    }
    Some(Allow { line, properties })
}

/// The log calls of a Rust source file, and the reports its allow comments raise by themselves.
fn scan(src: &str) -> (Vec<Call>, Vec<Report>)
{
    let mut cursor = Cursor::new(src);
    let mut calls = Vec::new();
    let mut reports = Vec::new();
    let mut block = AllowBlock::default();
    let mut qualifier: Option<String> = None;
    let bare_log = BareLog::of(src);
    while let Some(c) = cursor.peek(0)
    {
        if c.is_whitespace()
        {
            cursor.bump();
        }
        else if cursor.starts_with("//")
        {
            let line = cursor.line;
            cursor.skip(2);
            let body = cursor.line_comment();
            block.comment(line, &body, &mut reports);
        }
        else if cursor.starts_with("/*")
        {
            cursor.skip(2);
            cursor.block_comment();
        }
        else if let Some((prefix, hashes)) = cursor.literal_start()
        {
            block.code(cursor.line);
            cursor.string_literal(prefix, hashes);
            qualifier = None;
        }
        else if c == '\''
        {
            block.code(cursor.line);
            cursor.char_or_lifetime();
            qualifier = None;
        }
        else if c == '_' || c.is_alphabetic()
        {
            let line = cursor.line;
            block.code(line);
            let ident = cursor.identifier();
            if cursor.starts_with("::")
            {
                cursor.skip(2);
                qualifier = Some(ident);
                continue;
            }
            if let Some(message) =
                open_call(&mut cursor, qualifier.take().as_deref(), &ident, bare_log)
                && let Some(call) =
                    call_arguments(&mut cursor, line, message, &mut block, &mut reports)
            {
                calls.push(call);
            }
        }
        else
        {
            block.code(cursor.line);
            cursor.bump();
            qualifier = None;
        }
    }
    block.abandon(&mut reports);
    (calls, reports)
}

/// When the identifier just read, `ident` qualified by `qualifier`, opens a log call, where its
/// message stands, the `!` and the opening delimiter of a macro, or the `(` of a function,
/// consumed; `None` when it opens none.
fn open_call(
    cursor: &mut Cursor,
    qualifier: Option<&str>,
    ident: &str,
    bare_log: BareLog,
) -> Option<MessageArg>
{
    if LOG_MACROS.contains(&ident) && cursor.peek(0) == Some('!')
    {
        cursor.bump();
        cursor.skip_trivia();
        if matches!(cursor.peek(0), Some('(' | '[' | '{'))
        {
            cursor.bump();
            return Some(MessageArg::at(0, Wrap::Bare));
        }
        return None;
    }
    let message = log_function(qualifier, ident, bare_log)?;
    if cursor.peek(0) == Some('(')
    {
        cursor.bump();
        return Some(message);
    }
    None
}

/// Reads a log call's leading level and the string literal of its message, the cursor past its
/// opening delimiter; `None` when its message is not a literal.
fn call_arguments(
    cursor: &mut Cursor,
    line: usize,
    message: MessageArg,
    block: &mut AllowBlock,
    reports: &mut Vec<Report>,
) -> Option<Call>
{
    let allows = block.take_for(line);
    for _ in 0..message.before
    {
        cursor.skip_argument();
    }
    cursor.skip_trivia();
    let level = cursor.level();
    cursor.skip_trivia();
    let opened = cursor.open_wrap(message.wrap);
    cursor.skip_trivia();
    let literal = cursor.literal_start().filter(|_| opened);
    let Some((prefix, hashes)) = literal
    else
    {
        // A call whose message is not a literal has nothing to judge; its allows suppress
        // nothing.
        let mut held = AllowBlock {
            allows,
            ..AllowBlock::default()
        };
        held.abandon(reports);
        return None;
    };
    let text = cursor.string_literal(prefix, hashes);
    Some(Call {
        line,
        level,
        text,
        allows,
    })
}

/// The reports for one Rust source file of a crate named by `names`.
fn lint_source(src: &str, names: &[String]) -> Vec<Report>
{
    let (calls, mut reports) = scan(src);
    for call in calls
    {
        let mut allowed: Vec<(usize, Property, bool)> = call
            .allows
            .iter()
            .flat_map(|a| a.properties.iter().map(|&p| (a.line, p, false)))
            .collect();
        for property in Property::ALL
        {
            if !property.broken_by(&call.text, call.level.as_deref(), names)
            {
                continue;
            }
            match allowed.iter_mut().find(|(_, p, _)| *p == property)
            {
                Some(entry) => entry.2 = true,
                None => reports.push(Report {
                    line: call.line,
                    finding: Finding::Breaks(property),
                }),
            }
        }
        for (line, property, used) in allowed
        {
            if !used
            {
                reports.push(Report {
                    line,
                    finding: Finding::UnusedAllow(property),
                });
            }
        }
    }
    reports.sort_by_key(|r| r.line);
    reports
}

// ── Crates ──────────────────────────────────────────────────────────────────

/// The names a manifest gives its package and its binaries: the names its lines are logged
/// under.
fn crate_names(manifest: &str) -> Vec<String>
{
    let mut names: Vec<String> = Vec::new();
    let mut in_named_table = false;
    for line in manifest.lines().map(str::trim)
    {
        if line.starts_with('[')
        {
            in_named_table = line == "[package]" || line == "[[bin]]";
            continue;
        }
        let Some((key, value)) = line.split_once('=')
        else
        {
            continue;
        };
        let name = value.trim().trim_matches('"');
        if in_named_table && key.trim() == "name" && !names.iter().any(|n| n == name)
        {
            names.push(name.to_string());
        }
    }
    names
}

/// Whether the walk passes over a directory: a build output or a hidden one.
fn skipped_dir(name: &str) -> bool
{
    name == "target" || name.starts_with('.')
}

/// The Rust source files under `root`, sorted, each with the names of the crate it belongs to:
/// those of the manifest in its directory or the nearest one above it. A file under no package's
/// manifest, such as the std overlay's sources under `runtime/ruststd/src`, is logged under its
/// program's name, and has none.
fn sources(root: &Path) -> Result<Vec<(PathBuf, Vec<String>)>>
{
    let mut found = Vec::new();
    let mut pending = vec![(root.to_path_buf(), Vec::new())];
    while let Some((dir, inherited)) = pending.pop()
    {
        let manifest = dir.join("Cargo.toml");
        let names = if manifest.is_file()
        {
            crate_names(
                &fs::read_to_string(&manifest)
                    .with_context(|| format!("reading {}", manifest.display()))?,
            )
        }
        else
        {
            inherited
        };
        for entry in fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))?
        {
            let path = entry
                .with_context(|| format!("reading {}", dir.display()))?
                .path();
            if path.extension().is_some_and(|e| e == "rs") && path.is_file()
            {
                found.push((path, names.clone()));
            }
        }
        for sub in subdirs(&dir)?
        {
            pending.push((sub, names.clone()));
        }
    }
    found.sort();
    Ok(found)
}

/// The subdirectories of `dir` the walk enters.
fn subdirs(dir: &Path) -> Result<Vec<PathBuf>>
{
    let mut dirs = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?
    {
        let entry = entry.with_context(|| format!("reading {}", dir.display()))?;
        let skipped = entry.file_name().to_str().is_none_or(skipped_dir);
        if entry.file_type()?.is_dir() && !skipped
        {
            dirs.push(entry.path());
        }
    }
    Ok(dirs)
}

/// Checks the log messages of every Rust source file under `root`, printing each report as
/// `<path>:<line>: <finding>`.
///
/// # Errors
///
/// Fails when a report is printed, or when a manifest, a directory or a source file cannot be
/// read.
pub fn check(root: &Path) -> Result<()>
{
    let mut failures = Vec::new();
    for (file, names) in sources(root)?
    {
        let src =
            fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
        let shown = file
            .strip_prefix(root)
            .unwrap_or(&file)
            .display()
            .to_string();
        for report in lint_source(&src, &names)
        {
            failures.push(format!("{shown}:{}: {}", report.line, report.finding));
        }
    }
    if failures.is_empty()
    {
        return Ok(());
    }
    for failure in &failures
    {
        eprintln!("{failure}");
    }
    bail!(
        "{} log message finding(s) against docs/coding-standards.md § Log Messages",
        failures.len()
    )
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// No property: what a conforming message breaks.
    const NONE: [Property; 0] = [];

    fn names(list: &[&str]) -> Vec<String>
    {
        list.iter().map(|n| (*n).to_string()).collect()
    }

    /// The properties `text`, logged at `level` by a crate named `svcmgr`, breaks.
    fn broken(text: &str, level: Option<&str>) -> Vec<Property>
    {
        Property::ALL
            .into_iter()
            .filter(|p| p.broken_by(text, level, &names(&["svcmgr"])))
            .collect()
    }

    fn findings(src: &str) -> Vec<(usize, Finding)>
    {
        lint_source(src, &names(&["svcmgr"]))
            .into_iter()
            .map(|r| (r.line, r.finding))
            .collect()
    }

    #[test]
    fn a_trailing_period_or_exclamation_mark_breaks_the_rule_even_before_a_newline_escape()
    {
        assert_eq!(broken("done.", None), [Property::TrailingPunctuation]);
        assert_eq!(broken("done!\\n", None), [Property::TrailingPunctuation]);
        assert_eq!(broken("done", None), NONE);
    }

    #[test]
    fn an_explanation_mark_breaks_the_rule_only_at_a_word_start()
    {
        assert_eq!(
            broken("cap refused (e.g. rights)", None),
            [Property::Explanation]
        );
        assert_eq!(broken("slots, etc", None), NONE);
        assert_eq!(broken("rights, i.e. none", None), [Property::Explanation]);
        assert_eq!(broken("svetc. stopped", None), NONE);
    }

    #[test]
    fn a_level_word_breaks_the_rule_and_failed_only_at_a_severe_level()
    {
        assert_eq!(broken("error: refused", None), [Property::LevelWord]);
        assert_eq!(broken("warning: slow", Some("info")), [Property::LevelWord]);
        assert_eq!(
            broken("FAILED to bind", Some("warn")),
            [Property::LevelWord]
        );
        assert_eq!(broken("FAILED to bind", Some("info")), NONE);
        assert_eq!(broken("errors seen: 3", None), NONE);
    }

    #[test]
    fn the_senders_own_name_before_a_colon_breaks_the_rule()
    {
        assert_eq!(broken("svcmgr: no memory", None), [Property::SenderName]);
        assert_eq!(broken("svcmgrd: no memory", None), NONE);
        assert_eq!(broken("restart: svcmgr refused", None), NONE);
    }

    #[test]
    #[expect(
        clippy::literal_string_with_formatting_args,
        reason = "the messages under test are format literals, as a log call gives them"
    )]
    fn a_hexadecimal_placeholder_needs_the_hash_flag_or_a_0x_before_it()
    {
        assert_eq!(broken("frame {:x}", None), [Property::HexPrefix]);
        assert_eq!(broken("id={id:016X}", None), [Property::HexPrefix]);
        assert_eq!(broken("frame 0x{:x}", None), NONE);
        assert_eq!(broken("frame {phys:#010x}", None), NONE);
        assert_eq!(broken("state {:x?}", None), NONE);
        assert_eq!(broken("literal {{:x}} brace", None), NONE);
        assert_eq!(
            broken("binds PCI {:04x}:{:02x}:{:02x}.{} ({:04x}:{:04x})", None),
            NONE
        );
        assert_eq!(broken("PCI {:04x}:{} id {:x}", None), [Property::HexPrefix]);
    }

    #[test]
    fn a_capitalised_first_word_breaks_the_rule_but_acronyms_and_identifiers_do_not()
    {
        assert_eq!(
            broken("Phase 4: cap surface", None),
            [Property::Capitalised]
        );
        assert_eq!(
            broken("A death queue drained", None),
            [Property::Capitalised]
        );
        for fine in [
            "DMA ready",
            "SET_DRIVERS_DIR answered",
            "InitInfo full",
            "Phase4 done",
            "{name} ready",
            "I/O error",
            "Notify(\\_SB.PCI0, 0x3) evaluated",
        ]
        {
            assert_eq!(broken(fine, None), NONE, "{fine}");
        }
    }

    #[test]
    fn the_scan_reads_the_literal_after_a_level_in_a_call_over_several_lines()
    {
        let src = "fn f()\n{\n    std::os::seraph::log!(\n        warn: \"a {}\", x\n    );\n}\n";
        let (calls, reports) = scan(src);
        assert_eq!(reports, Vec::new());
        let [call] = calls.as_slice()
        else
        {
            panic!("{calls:?}");
        };
        assert_eq!(
            (call.line, call.level.as_deref(), call.text.as_str()),
            (3, Some("warn"), "a {}")
        );
    }

    #[test]
    fn the_scan_skips_calls_inside_comments_strings_and_character_literals()
    {
        let src = concat!(
            "// log!(\"in a comment.\");\n",
            "/* kprintln!(\"in a block. /* nested */ comment.\"); */\n",
            "let s = \"log!(\\\"in a string.\\\")\";\n",
            "let q = '\\'';\n",
            "let c = '\"'; let r = r#\"log!(\"raw.\")\"#;\n",
            "kprintln!(\"seen\");\n",
        );
        let (calls, _) = scan(src);
        let texts: Vec<&str> = calls.iter().map(|c| c.text.as_str()).collect();
        assert_eq!(texts, ["seen"]);
    }

    #[test]
    fn the_scan_takes_inits_and_logds_log_functions_but_no_other_log_function()
    {
        let src = concat!(
            "logging::log(LEVEL_INFO, \"a\");\nself_log(\"b\");\nother::log(\"c\");\n",
            "log(LEVEL_INFO, \"d\");\n",
            "self_log(buf);\nfatal(\"e\");\nretain_own(LEVEL_WARN, b\"f\");\n",
            "retain_own(level(1, 2), b\"g\");\nretain_own(LEVEL_WARN, buf.as_bytes());\n",
        );
        let (calls, _) = scan(src);
        let texts: Vec<&str> = calls.iter().map(|c| c.text.as_str()).collect();
        assert_eq!(texts, ["a", "b", "e", "f", "g"]);
    }

    #[test]
    fn the_scan_reads_inits_formatted_and_parts_messages_and_stds_format_arguments()
    {
        let src = concat!(
            "logging::log_fmt(LEVEL_INFO, format_args!(\"a={bias:#x}\"));\n",
            "log_parts(LEVEL_WARN, &[b\"b \", name]);\n",
            "logging::log_parts(\n    ipc::stream_labels::LEVEL_ERROR,\n    &[\n        b\"c \",\n    ],\n);\n",
            "log_parts(LEVEL_WARN, &[name, b\": not read\"]);\n",
            "log_parts(level, parts);\n",
            "__emit_at(LEVEL_WARN, core::format_args!(\"d {err}\"));\n",
            "__emit(::core::format_args!(\"e\"));\n",
            "__emit_at(level, args);\n",
        );
        let (calls, _) = scan(src);
        let texts: Vec<&str> = calls.iter().map(|c| c.text.as_str()).collect();
        assert_eq!(texts, ["a={bias:#x}", "b ", "c ", "d {err}", "e"]);
    }

    #[test]
    fn the_scan_takes_ktests_log_functions()
    {
        let src = concat!(
            "crate::log(\"a\");\n",
            "crate::log_u64(\"b=\", n);\n",
            "crate::log_version(\"c \", v);\n",
            "crate::log_args(format_args!(\"d {n}\"));\n",
            "log_args(core::format_args!(\"e\"));\n",
            "crate::log(reason);\n",
            "crate::log_with(|out| out.write_str(\"f\"));\n",
        );
        let (calls, _) = scan(src);
        let texts: Vec<&str> = calls.iter().map(|c| c.text.as_str()).collect();
        assert_eq!(texts, ["a", "b=", "c ", "d {n}", "e"]);
    }

    #[test]
    fn a_level_constant_before_the_message_gives_the_call_its_level()
    {
        let src = concat!(
            "logging::log(ipc::stream_labels::LEVEL_WARN, \"FAILED to bind\");\n",
            "logging::log(LEVEL_INFO, \"FAILED to bind\");\n",
            "logging::log(LEVEL_LOUD, \"x\");\n",
            "logging::log(level, text);\n",
        );
        let (calls, _) = scan(src);
        let read: Vec<(Option<&str>, &str)> = calls
            .iter()
            .map(|c| (c.level.as_deref(), c.text.as_str()))
            .collect();
        assert_eq!(
            read,
            [
                (Some("warn"), "FAILED to bind"),
                (Some("info"), "FAILED to bind")
            ]
        );
        assert_eq!(findings(src), [(1, Finding::Breaks(Property::LevelWord))]);
    }

    #[test]
    fn a_bare_log_call_is_read_where_the_file_imports_or_defines_inits_log()
    {
        let imported =
            "use crate::logging::{log, log_parts};\nfn f() { log(LEVEL_INFO, \"a\"); }\n";
        let defined = "pub fn log(msg: &str) {}\nfn f() { log(\"b\"); }\n";
        let other = "use crate::logging::log_parts;\nfn f() { log(\"c\"); }\n";
        let texts = |src| -> Vec<String> { scan(src).0.into_iter().map(|c| c.text).collect() };
        assert_eq!(texts(imported), ["a"]);
        assert_eq!(texts(defined), ["b"]);
        assert_eq!(texts(other), Vec::<String>::new());
    }

    #[test]
    fn a_raw_string_message_is_read_to_its_closing_hashes()
    {
        let (calls, _) = scan("log!(r#\"say \"hi\".\"#);\n");
        let texts: Vec<&str> = calls.iter().map(|c| c.text.as_str()).collect();
        assert_eq!(texts, ["say \"hi\"."]);
    }

    #[test]
    fn an_allow_suppresses_only_the_properties_it_names_on_the_call_below_it()
    {
        let src = concat!(
            "// log-lint: allow(capitalised) the core-death case matches it\n",
            "log!(\"Ready.\");\n",
        );
        assert_eq!(
            findings(src),
            [(2, Finding::Breaks(Property::TrailingPunctuation))]
        );
    }

    #[test]
    fn an_allow_that_suppresses_nothing_is_reported()
    {
        let unused = "// log-lint: allow(hex-prefix) matched by a case\nlog!(\"ready\");\n";
        assert_eq!(
            findings(unused),
            [(1, Finding::UnusedAllow(Property::HexPrefix))]
        );
        let detached = "// log-lint: allow(capitalised) matched by a case\n\nlog!(\"Ready\");\n";
        assert_eq!(
            findings(detached),
            [
                (1, Finding::UnusedAllow(Property::Capitalised)),
                (3, Finding::Breaks(Property::Capitalised)),
            ]
        );
        let code_between = concat!(
            "// log-lint: allow(capitalised) matched by a case\n",
            "let x = f(); // a note\n",
            "log!(\"Ready\");\n",
        );
        assert_eq!(
            findings(code_between),
            [
                (1, Finding::UnusedAllow(Property::Capitalised)),
                (3, Finding::Breaks(Property::Capitalised)),
            ]
        );
        let not_literal = "// log-lint: allow(capitalised) matched by a case\nself_log(buf);\n";
        assert_eq!(
            findings(not_literal),
            [(1, Finding::UnusedAllow(Property::Capitalised))]
        );
    }

    #[test]
    fn an_allow_without_a_rationale_or_with_an_unknown_property_is_reported()
    {
        let bare = "// log-lint: allow(capitalised)\nlog!(\"Ready\");\n";
        assert_eq!(
            findings(bare),
            [
                (1, Finding::MalformedAllow),
                (2, Finding::Breaks(Property::Capitalised))
            ]
        );
        let unknown = "// log-lint: allow(shouting) a case matches it\nlog!(\"ready\");\n";
        assert_eq!(
            findings(unknown),
            [(1, Finding::UnknownProperty("shouting".to_string()))]
        );
    }

    #[test]
    fn a_crates_names_are_its_package_and_binary_names_once_each()
    {
        let manifest = "[package]\nname = \"fatfs\"\n\n[[bin]]\nname = \"fatfs\"\n\n[[bin]]\nname = \"fsck\"\n\n[dependencies]\nname = \"x\"\n";
        assert_eq!(crate_names(manifest), ["fatfs", "fsck"]);
    }

    /// A fresh directory under the system's temporary directory, unique to the test and process.
    fn scratch(tag: &str) -> PathBuf
    {
        let dir =
            std::env::temp_dir().join(format!("seraph-log-lint-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn put(path: &Path, text: &str)
    {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// The sources `check` reads under `root`, relative to it, each with its crate's names.
    fn read_sources(root: &Path) -> Vec<(String, Vec<String>)>
    {
        sources(root)
            .unwrap()
            .into_iter()
            .map(|(path, names)| {
                let shown = path.strip_prefix(root).unwrap().display().to_string();
                (shown, names)
            })
            .collect()
    }

    #[test]
    fn the_check_reads_every_source_under_its_nearest_crates_names_but_no_build_output()
    {
        let root = scratch("tree");
        put(&root.join("Cargo.toml"), "[workspace]\nmembers = [\"a\"]\n");
        put(&root.join("a/Cargo.toml"), "[package]\nname = \"a\"\n");
        put(&root.join("a/src/main.rs"), "fn f() { log!(\"ready\"); }\n");
        put(
            &root.join("a/target/x.rs"),
            "fn f() { log!(\"Ready.\"); }\n",
        );
        put(
            &root.join("a/.hidden/x.rs"),
            "fn f() { log!(\"Ready.\"); }\n",
        );
        put(
            &root.join("a/inner/Cargo.toml"),
            "[package]\nname = \"inner\"\n",
        );
        put(
            &root.join("a/inner/src/lib.rs"),
            "fn f() { log!(\"a: ready\"); }\n",
        );
        put(
            &root.join("std/src/sys/fs.rs"),
            "fn f() { log!(\"a: ready\"); }\n",
        );
        assert_eq!(
            read_sources(&root),
            [
                ("a/inner/src/lib.rs".to_string(), names(&["inner"])),
                ("a/src/main.rs".to_string(), names(&["a"])),
                ("std/src/sys/fs.rs".to_string(), names(&[])),
            ]
        );
        check(&root).unwrap();
        put(
            &root.join("std/src/sys/fs.rs"),
            "fn f() { log!(\"Ready\"); }\n",
        );
        assert!(check(&root).is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
