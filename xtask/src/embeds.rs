// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/embeds.rs

//! The files a Rust source embeds: the string-literal argument of each
//! `include_str!` and `include_bytes!` call in its code, resolved against
//! the source's directory as the compiler resolves it. The source is read as
//! tokens, so a macro's name inside a comment, a string literal or a raw
//! string literal is no call, and a call whose argument starts on a later
//! line is one. An argument the compiler computes (`env!`, `concat!`)
//! names no tracked file and is left out.

/// The macros whose argument a build embeds byte for byte. `include!` is
/// not one: it reads Rust tokens, so a comment in its file is a comment.
const EMBEDDING: [&[u8]; 2] = [b"include_str", b"include_bytes"];

/// The macros whose argument names a file a build reads: the embedding ones
/// and `include!`.
const READING: [&[u8]; 3] = [b"include_str", b"include_bytes", b"include"];

/// The repository paths `text`, the source at the repository path
/// `source`, embeds, in order, each once; an argument that leaves the
/// repository is left out.
#[must_use]
pub fn embedded_by(source: &str, text: &str) -> Vec<String>
{
    resolved(source, arguments(text, &EMBEDDING, &[]))
}

/// The repository paths `text`, the source at the repository path `source`,
/// reads at its build, in order, each once: the string-literal argument of
/// each `include_str!`, `include_bytes!` and `include!` call and of each
/// `#[path = "..."]` attribute, read as tokens as [`embedded_by`] reads
/// them, so an argument on a later line than its macro's name is one; an
/// argument that leaves the repository is left out.
#[must_use]
pub fn read_by(source: &str, text: &str) -> Vec<String>
{
    resolved(source, arguments(text, &READING, &[b"path"]))
}

/// `literals`, each resolved against `source`'s directory ([`resolve`]),
/// in order, each once.
fn resolved(source: &str, literals: Vec<&str>) -> Vec<String>
{
    let mut out: Vec<String> = Vec::new();
    for literal in literals
    {
        if let Some(path) = resolve(source, literal)
            && !out.contains(&path)
        {
            out.push(path);
        }
    }
    out
}

/// `literal`, a path a source at the repository path `source` names,
/// resolved against the source's directory; `None` when it leaves the
/// repository.
#[must_use]
pub fn resolve(source: &str, literal: &str) -> Option<String>
{
    let dir = source.rsplit_once('/').map_or("", |(dir, _)| dir);
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for part in literal.split('/')
    {
        match part
        {
            "" | "." =>
            {}
            ".." =>
            {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// The string-literal arguments of the calls of `macros` in `text`'s code,
/// and the string-literal values of its `#[<name> = "..."]` attributes whose
/// name is one of `attributes`, in order.
fn arguments<'a>(text: &'a str, macros: &[&[u8]], attributes: &[&[u8]]) -> Vec<&'a str>
{
    let mut cursor = Cursor { text, at: 0 };
    let mut out = Vec::new();
    while let Some(byte) = cursor.peek(0)
    {
        match byte
        {
            b'/' if cursor.peek(1) == Some(b'/') => cursor.line_comment(),
            b'/' if cursor.peek(1) == Some(b'*') => cursor.block_comment(),
            b'"' =>
            {
                cursor.string();
            }
            b'\'' => cursor.char_or_lifetime(),
            b'#' if !attributes.is_empty() =>
            {
                cursor.bump(1);
                if let Some(literal) = cursor.attribute_value(attributes)
                {
                    out.push(literal);
                }
            }
            b if b.is_ascii_alphabetic() || b == b'_' =>
            {
                let word = cursor.word();
                if (word == b"r" || word == b"br") && cursor.raw_string_ahead()
                {
                    cursor.raw_string();
                }
                else if macros.contains(&word)
                    && let Some(literal) = cursor.call_argument()
                {
                    out.push(literal);
                }
            }
            _ => cursor.bump(1),
        }
    }
    out
}

/// A position in a Rust source, read byte by byte: every token boundary the
/// reading stops at is an ASCII byte, so each is a character boundary.
pub(crate) struct Cursor<'a>
{
    pub(crate) text: &'a str,
    pub(crate) at: usize,
}

impl<'a> Cursor<'a>
{
    /// The byte `ahead` bytes past the position.
    pub(crate) fn peek(&self, ahead: usize) -> Option<u8>
    {
        self.text
            .as_bytes()
            .get(self.at.saturating_add(ahead))
            .copied()
    }

    pub(crate) fn bump(&mut self, by: usize)
    {
        self.at = self.at.saturating_add(by).min(self.text.len());
    }

    /// Skip to the end of the line.
    pub(crate) fn line_comment(&mut self)
    {
        while self.peek(0).is_some_and(|b| b != b'\n')
        {
            self.bump(1);
        }
    }

    /// Skip a block comment, nested ones included.
    pub(crate) fn block_comment(&mut self)
    {
        self.bump(2);
        let mut depth = 1usize;
        while depth > 0
        {
            match (self.peek(0), self.peek(1))
            {
                (None, _) => return,
                (Some(b'/'), Some(b'*')) =>
                {
                    depth = depth.saturating_add(1);
                    self.bump(2);
                }
                (Some(b'*'), Some(b'/')) =>
                {
                    depth = depth.saturating_sub(1);
                    self.bump(2);
                }
                _ => self.bump(1),
            }
        }
    }

    /// Read a string literal at its opening quote; its text, or `None`
    /// when it holds an escape (a path names none) or is not closed.
    pub(crate) fn string(&mut self) -> Option<&'a str>
    {
        self.bump(1);
        let start = self.at;
        let mut escaped = false;
        loop
        {
            match self.peek(0)?
            {
                b'\\' =>
                {
                    escaped = true;
                    self.bump(2);
                }
                b'"' =>
                {
                    let end = self.at;
                    self.bump(1);
                    return if escaped
                    {
                        None
                    }
                    else
                    {
                        self.text.get(start..end)
                    };
                }
                _ => self.bump(1),
            }
        }
    }

    /// Whether a raw string's hashes and opening quote follow the position.
    pub(crate) fn raw_string_ahead(&self) -> bool
    {
        let mut ahead = 0usize;
        while self.peek(ahead) == Some(b'#')
        {
            ahead = ahead.saturating_add(1);
        }
        self.peek(ahead) == Some(b'"')
    }

    /// Read a raw string literal at its hashes or opening quote; its text, or
    /// `None` when it is not closed.
    pub(crate) fn raw_string(&mut self) -> Option<&'a str>
    {
        let mut hashes = 0usize;
        while self.peek(0) == Some(b'#')
        {
            hashes = hashes.saturating_add(1);
            self.bump(1);
        }
        self.bump(1);
        let start = self.at;
        loop
        {
            if self.peek(0)? == b'"' && (1..=hashes).all(|n| self.peek(n) == Some(b'#'))
            {
                let end = self.at;
                self.bump(hashes.saturating_add(1));
                return self.text.get(start..end);
            }
            self.bump(1);
        }
    }

    /// Skip a character literal, or the quote of a lifetime or a label.
    pub(crate) fn char_or_lifetime(&mut self)
    {
        if self.peek(1) == Some(b'\\')
        {
            // An escape: `'\''`, `'\n'`, `'\u{..}'`, up to its closing quote.
            self.bump(3);
            while self.peek(0).is_some_and(|b| b != b'\'')
            {
                self.bump(1);
            }
            self.bump(1);
            return;
        }
        // A literal of one character, of up to four UTF-8 bytes, ends in a
        // quote; a lifetime does not.
        let width = self
            .text
            .get(self.at.saturating_add(1)..)
            .and_then(|rest| rest.chars().next())
            .map_or(1, char::len_utf8);
        if self.peek(width.saturating_add(1)) == Some(b'\'')
        {
            self.bump(width.saturating_add(2));
        }
        else
        {
            self.bump(1);
        }
    }

    /// Read an identifier or keyword at the position.
    pub(crate) fn word(&mut self) -> &'a [u8]
    {
        let start = self.at;
        while self
            .peek(0)
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            self.bump(1);
        }
        self.text.as_bytes().get(start..self.at).unwrap_or_default()
    }

    fn skip_whitespace(&mut self)
    {
        while self.peek(0).is_some_and(|b| b.is_ascii_whitespace())
        {
            self.bump(1);
        }
    }

    /// After an attribute's `#`: the string literal of a `[<name> = "..."]`
    /// attribute whose name is one of `names`; the position is left past
    /// what was read.
    fn attribute_value(&mut self, names: &[&[u8]]) -> Option<&'a str>
    {
        self.skip_whitespace();
        if self.peek(0) != Some(b'[')
        {
            return None;
        }
        self.bump(1);
        self.skip_whitespace();
        if !self
            .peek(0)
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            || !names.contains(&self.word())
        {
            return None;
        }
        self.skip_whitespace();
        if self.peek(0) != Some(b'=')
        {
            return None;
        }
        self.bump(1);
        self.skip_whitespace();
        if self.peek(0) != Some(b'"')
        {
            return None;
        }
        self.string()
    }

    /// After a macro's name: the string literal its call takes first, when
    /// `!`, an opening delimiter and a literal follow; the position is left
    /// past what was read.
    fn call_argument(&mut self) -> Option<&'a str>
    {
        self.skip_whitespace();
        if self.peek(0) != Some(b'!')
        {
            return None;
        }
        self.bump(1);
        self.skip_whitespace();
        if !matches!(self.peek(0), Some(b'(' | b'[' | b'{'))
        {
            return None;
        }
        self.bump(1);
        self.skip_whitespace();
        match self.peek(0)
        {
            Some(b'"') => self.string(),
            Some(b'r') if self.peek(1) == Some(b'#') || self.peek(1) == Some(b'"') =>
            {
                self.bump(1);
                self.raw_string()
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a call counted by a file name that appears anywhere on
    // its line, so every changed `lib.rs` read as embedded beside a
    // `lib.rs` that embeds another file.
    #[test]
    fn a_call_names_only_its_resolved_argument()
    {
        let text = "let c = include_str!(\"../../log-levels.conf\");\n";
        assert_eq!(
            embedded_by("services/init/log-levels/src/lib.rs", text),
            ["services/init/log-levels.conf"]
        );
        let text = "const A: &[u8] = include_bytes!(\"lib.rs\");";
        assert_eq!(embedded_by("a/src/main.rs", text), ["a/src/lib.rs"]);
    }

    // Defect caught: a macro's name in a comment or a literal read as a call,
    // which names a file nothing embeds.
    #[test]
    fn a_name_in_a_comment_or_a_literal_is_no_call()
    {
        let text = r##"
//! uses include_str!("x.txt") for its table
/* include_str!("y.txt") /* nested */ include_bytes!("z.bin") */
let s = "include_str!(\"w.txt\")";
let r = r#"include_str!("v.txt")"#;
let q = '"'; let e = '\''; fn f<'a>(x: &'a str) {}
let real = include_str!("u.txt");
"##;
        assert_eq!(embedded_by("a/b.rs", text), ["a/u.txt"]);
    }

    // Defect caught: a call whose argument starts on the next line, or a raw
    // string argument, missed, so a change to the file it embeds passes as
    // a comment change.
    #[test]
    fn a_call_over_lines_or_with_a_raw_argument_is_read()
    {
        let text = "core::arch::global_asm!(include_str!(\n    \"header.S\"\n));\n\
                    const T: &[u8] = include_bytes! (r#\"t.bin\"#);\n";
        assert_eq!(
            embedded_by("core/boot/src/arch/riscv64/mod.rs", text),
            [
                "core/boot/src/arch/riscv64/header.S",
                "core/boot/src/arch/riscv64/t.bin"
            ]
        );
    }

    // Defect caught: a computed argument, or one that leaves the
    // repository, taken as a tracked file.
    #[test]
    fn a_computed_or_escaping_argument_names_no_file()
    {
        let text = "include_bytes!(env!(\"STORE\")); include_str!(concat!(\"a\", \"b\"));\n\
                    include_str!(\"../../x\");";
        assert_eq!(embedded_by("a.rs", text), Vec::<String>::new());
    }
}
