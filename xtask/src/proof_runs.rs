// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/proof_runs.rs

//! The proof harnesses a change owes a local run of (docs/testing.md
//! § Bounded verification): each harness the change adds, and each whose body,
//! bounds, `kani::any` sizes or property it changes.
//!
//! A harness is read with what it is made of: its attributes and body, the
//! proof code it reaches (the helpers of its proof module, the property
//! functions, the macro that declares it), and the integer constants any of
//! those read, which are its bounds. Proof code is what a source compiles
//! under `cfg(kani)`, alone or with `test` and `fuzzing`. The change owes a
//! harness whose parts differ between the base and the head, compared as
//! tokens, so a comment or a reformatting owes none. The code a harness
//! verifies is no part of it: a proof that code breaks shows on
//! `kani-fuzz.yml`'s run of `master` (docs/conventions.md § CI Gating).
//!
//! The sources are read without the compiler, those of the crates a crate
//! depends on by path, directly or through another, among them. A name read by
//! a path is resolved in the module or the crate the path leads through, with
//! re-exports followed; any other by the imports of the block it stands in, then
//! the reader's module, then what its file imports and holds, then the modules
//! its file names. An import hides no other meaning outside the block it holds
//! in, and one that cannot be followed settles nothing. A name none of those
//! settles takes every item so named, or renamed to it by an `as`, of the crates
//! its path can lead to, and of any other each constant, so a doubt owes a run
//! and hides none.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::affected;
use crate::embeds::Cursor;
use crate::error::{Context as _, Result, bail};

/// The `git grep -E` pattern of a line that declares a proof harness.
const HARNESS_PATTERN: &str = r"^[[:space:]]*#\[kani::proof";

/// The words a `cfg` predicate of proof code is made of, `kani` among them.
const PROOF_CFG: [&str; 4] = ["any", "test", "kani", "fuzzing"];

/// The integer types, one of which a constant that is a bound has.
const INTEGERS: [&str; 12] = [
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
];

/// The path segments that lead to a module or a type of the reader's crate.
const RELATIVE: [&str; 4] = ["self", "super", "crate", "Self"];

/// The crates outside the tree a path can lead through, beside the integer
/// types: nothing read through one is part of a harness.
const OUTSIDE: [&str; 4] = ["core", "std", "alloc", "kani"];

// ── Tokens ────────────────────────────────────────────────────────────────────

/// A token of a Rust source; comments and whitespace are none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'a>
{
    /// An identifier, a keyword or a number.
    Word(&'a str),
    /// A string, a character or a lifetime.
    Literal(&'a str),
    /// One byte of punctuation, or of any other character.
    Mark(u8),
}

impl Token<'_>
{
    fn is(self, word: &str) -> bool
    {
        matches!(self, Token::Word(w) if w == word)
    }
}

/// The tokens of `text`.
fn tokens(text: &str) -> Vec<Token<'_>>
{
    let mut cursor = Cursor { text, at: 0 };
    let mut out = Vec::new();
    while let Some(byte) = cursor.peek(0)
    {
        let start = cursor.at;
        let literal = match byte
        {
            b'/' if cursor.peek(1) == Some(b'/') =>
            {
                cursor.line_comment();
                continue;
            }
            b'/' if cursor.peek(1) == Some(b'*') =>
            {
                cursor.block_comment();
                continue;
            }
            b if b.is_ascii_whitespace() =>
            {
                cursor.bump(1);
                continue;
            }
            b'"' =>
            {
                cursor.string();
                true
            }
            b'\'' =>
            {
                cursor.char_or_lifetime();
                true
            }
            b if b.is_ascii_alphanumeric() || b == b'_' =>
            {
                let raw =
                    matches!(cursor.word(), b"r" | b"br" | b"cr") && cursor.raw_string_ahead();
                if raw
                {
                    cursor.raw_string();
                }
                raw
            }
            _ =>
            {
                cursor.bump(1);
                out.push(Token::Mark(byte));
                continue;
            }
        };
        let read = text.get(start..cursor.at).unwrap_or_default();
        out.push(
            if literal
            {
                Token::Literal(read)
            }
            else
            {
                Token::Word(read)
            },
        );
    }
    out
}

/// `tokens` as one line, equal for two formattings of the same code: a comma
/// before a closing delimiter, which a formatter adds and drops, is left out.
fn line(tokens: &[Token<'_>]) -> String
{
    let mut out = String::new();
    for (at, token) in tokens.iter().enumerate()
    {
        let next = tokens.get(at.saturating_add(1));
        if *token == Token::Mark(b',') && matches!(next, Some(Token::Mark(b')' | b']' | b'}')))
        {
            continue;
        }
        match token
        {
            Token::Word(text) | Token::Literal(text) => out.push_str(text),
            Token::Mark(byte) => out.push(char::from(*byte)),
        }
        out.push(' ');
    }
    out
}

/// The index past the group `tokens` opens at `at`, a delimiter, or the end.
fn past_group(tokens: &[Token<'_>], at: usize) -> usize
{
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate().skip(at)
    {
        match token
        {
            Token::Mark(b'(' | b'[' | b'{') => depth = depth.saturating_add(1),
            Token::Mark(b')' | b']' | b'}') =>
            {
                depth = depth.saturating_sub(1);
                if depth == 0
                {
                    return index.saturating_add(1);
                }
            }
            Token::Word(_) | Token::Literal(_) | Token::Mark(_) =>
            {}
        }
    }
    tokens.len()
}

/// The first `;` or, with `block`, `{` of `tokens` from `at` outside a
/// group, or the end.
fn item_stop(tokens: &[Token<'_>], at: usize, block: Block) -> usize
{
    let mut index = at;
    while let Some(token) = tokens.get(index)
    {
        match token
        {
            Token::Mark(b';') => return index,
            Token::Mark(b'{') if block == Block::Ends => return index,
            Token::Mark(b'(' | b'[' | b'{') => index = past_group(tokens, index),
            Token::Word(_) | Token::Literal(_) | Token::Mark(_) => index = index.saturating_add(1),
        }
    }
    index
}

/// Whether a block ends an item's head ([`item_stop`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Block
{
    /// A function's or a type's: its body or its fields.
    Ends,
    /// A constant's: part of its value.
    Inside,
}

// ── Items ─────────────────────────────────────────────────────────────────────

/// What an item is to a harness that names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind
{
    /// A proof harness.
    Harness,
    /// A function in an `impl` or a trait of proof code.
    Method,
    /// Any other item of proof code.
    Proof,
    /// An integer constant of the code under proof.
    Bound,
    /// Any other item of the code under proof, outside an `impl` and a trait: no
    /// part of a harness, but what a name of it means.
    Other,
}

/// A name an item reads.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Read
{
    name: String,
    /// The first segment of its path, when it is read by one.
    root: Option<String>,
    /// The path segment before it, when it has one that names a module or a
    /// type, or `crate`.
    through: Option<String>,
    /// Whether it follows a `.`, so it can only be a method.
    method: bool,
}

/// An item of a crate's sources, as a part of a harness.
#[derive(Clone, Debug)]
struct Item
{
    kind: Kind,
    name: String,
    /// Its source's place in the crate's list of them.
    source: usize,
    /// The module it lies in: its source's, then each inline one, then the
    /// type or trait it is a member of.
    module: Vec<String>,
    /// Whether it is a member of a type or a trait.
    member: bool,
    text: String,
    reads: BTreeSet<Read>,
    /// What a `use` in its own body brings in.
    imports: Imports,
    /// The first segment of each path one brings in by `*`.
    globs: BTreeSet<String>,
    /// The names of `imports` the item reads only in a block that imports them.
    covered: BTreeSet<String>,
}

/// A name a `use` brings into a source.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Import
{
    /// The name where it is defined, which an `as` can change.
    name: String,
    /// The path segment before it: the module or the crate that gives it.
    parent: String,
    /// The first segment of the path.
    root: String,
}

/// The names a source imports, each with what it can be: two modules of a
/// source can import one name from two places.
type Imports = BTreeMap<String, Vec<Import>>;

/// A crate whose sources are read: the harnesses' own, or one it depends on.
#[derive(Clone, Debug, Default)]
struct Crate
{
    /// Each source: its path and its text.
    sources: Vec<(String, String)>,
    /// The crates its sources can name, itself among them, each by the name
    /// they use, with its place in the list of crates.
    externs: BTreeMap<String, usize>,
    /// The crates outside the tree it depends on, by the names its sources use.
    outside: BTreeSet<String>,
}

/// A source of a crate, as its items' names are resolved in it.
#[derive(Clone, Debug)]
struct Source
{
    path: String,
    /// Its crate's place in the list of crates; the harnesses' own is first.
    krate: usize,
    imports: Imports,
    /// The first segment of each path it imports by `*`.
    globs: BTreeSet<String>,
    /// Every word of it.
    words: BTreeSet<String>,
}

/// Where the reader of a source stands.
#[derive(Clone)]
struct Scope
{
    source: usize,
    module: Vec<String>,
    /// Whether everything here is proof code.
    proof: bool,
}

/// The items of one crate's sources that a harness can be made of.
#[derive(Debug, Default)]
struct Reader
{
    items: Vec<Item>,
    /// Each `macro_rules!` that declares harnesses, by name.
    declaring: BTreeSet<String>,
    /// Each call of a macro at item level in proof code: the macro's name, the
    /// scope's source and module, and the first word and text of each entry
    /// of its body.
    calls: Vec<Call>,
    /// The sources that hold an out-of-line module of proof code.
    proof_sources: Vec<String>,
    /// What the source read last imports.
    imports: Imports,
    /// The first segment of each path the source read last imports by `*`.
    globs: BTreeSet<String>,
    /// Every module declared, in line or in a file of its own.
    modules: BTreeSet<String>,
}

/// A call of a macro at item level.
#[derive(Debug)]
struct Call
{
    name: String,
    source: usize,
    module: Vec<String>,
    entries: Vec<(String, String)>,
}

/// Whether the attribute `tokens` (from its `[`) is a `cfg` whose predicate
/// names `kani`, alone or beside `test` and `fuzzing`: the code it marks is
/// compiled for a check, never into the crate as it runs. A target's module
/// that `cfg(all(kani, ...))` compiles for its proofs is no proof code.
fn marks_proof(attribute: &[Token<'_>]) -> bool
{
    let mut words = attribute.iter().filter_map(|t| match t
    {
        Token::Word(word) => Some(*word),
        Token::Literal(_) | Token::Mark(_) => None,
    });
    let predicate = (words.next() == Some("cfg")).then(|| words.collect::<Vec<_>>());
    predicate.is_some_and(|p| p.contains(&"kani") && p.iter().all(|w| PROOF_CFG.contains(w)))
}

/// Whether the attribute `tokens` (from its `[`) is `cfg(test)`.
fn marks_test(attribute: &[Token<'_>]) -> bool
{
    line(attribute) == "[ cfg ( test ) ] "
}

/// Whether `tokens` hold an attribute that declares a harness:
/// `#[kani::proof]` or `#[kani::proof_for_contract(..)]`.
fn declares_harness(tokens: &[Token<'_>]) -> bool
{
    tokens.windows(5).any(|w| {
        matches!(
            w,
            [
                Token::Mark(b'['),
                Token::Word("kani"),
                Token::Mark(b':'),
                Token::Mark(b':'),
                Token::Word("proof" | "proof_for_contract"),
            ]
        )
    })
}

/// The names `tokens` read, less those they bind themselves: a `let`, a
/// `const` or a parameter.
fn reads(tokens: &[Token<'_>]) -> BTreeSet<Read>
{
    let at = |index: Option<usize>| index.and_then(|i| tokens.get(i)).copied();
    let colon = Some(Token::Mark(b':'));
    let mut bound: BTreeSet<&str> = BTreeSet::new();
    let mut found: Vec<(Read, bool)> = Vec::new();
    for (index, token) in tokens.iter().enumerate()
    {
        let Token::Word(word) = *token
        else
        {
            continue;
        };
        if word.starts_with(|c: char| c.is_ascii_digit())
        {
            continue;
        }
        let before = |n: usize| at(index.checked_sub(n));
        let after = |n: usize| at(index.checked_add(n));
        let path = before(1) == colon && before(2) == colon;
        // The path's segments, last first, back to one that is no word (the
        // `>` of `<T as Trait>::NAME`), which leaves the root unknown.
        let mut segments = Vec::new();
        let mut back = 0usize;
        while before(back.saturating_add(1)) == colon
            && before(back.saturating_add(2)) == colon
            && let Some(Token::Word(segment)) = before(back.saturating_add(3))
        {
            segments.push(segment);
            back = back.saturating_add(3);
        }
        let through = segments
            .first()
            .filter(|s| **s == "crate" || !RELATIVE.contains(s))
            .map(|s| (*s).to_owned());
        // `name: ..` is a field, a parameter or a typed binding.
        let named = after(1) == colon && after(2) != colon;
        let declared = before(1).is_some_and(|t| t.is("let") || t.is("const"))
            || (before(1).is_some_and(|t| t.is("mut")) && before(2).is_some_and(|t| t.is("let")));
        if (named || declared) && !path
        {
            bound.insert(word);
            continue;
        }
        // `..name` is a range's end or a struct's rest, not a member.
        let method = before(1) == Some(Token::Mark(b'.')) && before(2) != Some(Token::Mark(b'.'));
        let called = after(1) == Some(Token::Mark(b'('));
        let read = Read {
            name: word.to_owned(),
            root: segments.last().map(|s| (*s).to_owned()),
            through,
            method,
        };
        found.push((read, path || method || called));
    }
    found
        .into_iter()
        .filter(|(read, free)| *free || !bound.contains(read.name.as_str()))
        .map(|(read, _)| read)
        .collect()
}

impl Reader
{
    /// Read the items of `tokens`, a source or the inside of a module, an
    /// `impl` or a trait.
    fn read(&mut self, tokens: &[Token<'_>], scope: &Scope, inside: Inside)
    {
        let mut scope = scope.clone();
        let mut at = 0usize;
        while at < tokens.len()
        {
            let start = at;
            let (mut proof, mut test) = (scope.proof, false);
            while tokens.get(at) == Some(&Token::Mark(b'#'))
            {
                let open = at.saturating_add(1);
                let inner = usize::from(tokens.get(open) == Some(&Token::Mark(b'!')));
                let open = open.saturating_add(inner);
                let end = past_group(tokens, open);
                let attribute = tokens.get(open..end).unwrap_or_default();
                // An inner attribute is its module's, not the next item's.
                if inner == 1
                {
                    scope.proof |= marks_proof(attribute);
                    proof |= scope.proof;
                }
                else
                {
                    proof |= marks_proof(attribute);
                    test |= marks_test(attribute);
                }
                at = end.max(at.saturating_add(1));
            }
            let (end, item) = head(tokens, at);
            at = end.max(at.saturating_add(1));
            if test
            {
                continue;
            }
            let whole = tokens.get(start..end).unwrap_or_default();
            self.place(
                item,
                whole,
                &Scope {
                    proof,
                    ..scope.clone()
                },
                inside,
            );
        }
    }

    /// Take the item `item`, whose tokens, its attributes among them, are
    /// `whole`.
    fn place(&mut self, item: Head<'_>, whole: &[Token<'_>], scope: &Scope, inside: Inside)
    {
        let body = || {
            let open = whole.iter().rposition(|t| *t == Token::Mark(b'}'));
            let start = item_block(whole);
            start
                .zip(open)
                .and_then(|(s, e)| whole.get(s.saturating_add(1)..e))
        };
        match item
        {
            Head::Module(name) =>
            {
                self.modules.insert(name.to_owned());
                let mut module = scope.module.clone();
                module.push(name.to_owned());
                if let Some(body) = body()
                {
                    let scope = Scope {
                        module,
                        ..scope.clone()
                    };
                    self.read(body, &scope, Inside::Module);
                }
                else if scope.proof
                {
                    self.proof_sources.push(module.join("/"));
                }
            }
            Head::Impl(name) =>
            {
                if let Some(body) = body()
                {
                    let mut module = scope.module.clone();
                    module.push(name.to_owned());
                    let scope = Scope {
                        module,
                        ..scope.clone()
                    };
                    self.read(body, &scope, Inside::Type);
                }
                // A trait's impl is reached through the type's name, as
                // `kani::any::<T>()` reaches `T`'s `Arbitrary`.
                if scope.proof && whole.iter().any(|t| t.is("for"))
                {
                    self.push(Kind::Proof, name, whole, scope, Inside::Module);
                }
            }
            Head::Use => imported(whole, &mut self.imports, &mut self.globs),
            Head::Macro(name) if scope.proof =>
            {
                if declares_harness(whole)
                {
                    self.declaring.insert(name.to_owned());
                }
                self.push(Kind::Proof, name, whole, scope, inside);
            }
            Head::Call(name) if scope.proof => self.calls.push(Call {
                name: name.to_owned(),
                source: scope.source,
                module: scope.module.clone(),
                entries: entries(whole),
            }),
            Head::Function(name) if scope.proof =>
            {
                let kind = if declares_harness(whole)
                {
                    Kind::Harness
                }
                else if inside == Inside::Type
                {
                    Kind::Method
                }
                else
                {
                    Kind::Proof
                };
                self.push(kind, name, whole, scope, inside);
            }
            // `const _` has no name to be read by.
            Head::Constant("_") =>
            {}
            Head::Constant(name) | Head::Type(name) if scope.proof =>
            {
                self.push(Kind::Proof, name, whole, scope, inside);
            }
            Head::Constant(name) if is_integer(whole) =>
            {
                self.push(Kind::Bound, name, whole, scope, inside);
            }
            Head::Macro(name) | Head::Function(name) | Head::Constant(name) | Head::Type(name)
                if inside == Inside::Module =>
            {
                self.push(Kind::Other, name, &[], scope, inside);
            }
            Head::Macro(_)
            | Head::Call(_)
            | Head::Function(_)
            | Head::Constant(_)
            | Head::Type(_)
            | Head::Other =>
            {}
        }
    }

    fn push(&mut self, kind: Kind, name: &str, whole: &[Token<'_>], scope: &Scope, inside: Inside)
    {
        let mut reads = reads(whole);
        reads.retain(|r| r.name != name || r.root.is_some());
        let Local {
            imports,
            globs,
            covered,
        } = local(whole);
        self.items.push(Item {
            kind,
            name: name.to_owned(),
            source: scope.source,
            module: scope.module.clone(),
            member: inside == Inside::Type,
            text: line(whole),
            reads,
            imports,
            globs,
            covered,
        });
    }

    /// Make each entry of a call of a macro that declares harnesses the
    /// harness its first word names.
    fn expand(&mut self)
    {
        for call in std::mem::take(&mut self.calls)
        {
            if !self.declaring.contains(&call.name)
            {
                continue;
            }
            for (name, text) in call.entries
            {
                self.items.push(Item {
                    kind: Kind::Harness,
                    name,
                    source: call.source,
                    module: call.module.clone(),
                    member: false,
                    reads: reads(&tokens(&text))
                        .into_iter()
                        .chain([Read {
                            name: call.name.clone(),
                            root: None,
                            through: None,
                            method: false,
                        }])
                        .collect(),
                    text,
                    imports: Imports::new(),
                    globs: BTreeSet::new(),
                    covered: BTreeSet::new(),
                });
            }
        }
    }
}

/// What the items being read lie in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Inside
{
    Module,
    Type,
}

/// An item's kind and name, as its first words give them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Head<'a>
{
    Module(&'a str),
    /// An `impl` or a trait, by the type it is of or the trait's name.
    Impl(&'a str),
    Macro(&'a str),
    Call(&'a str),
    Function(&'a str),
    Constant(&'a str),
    Type(&'a str),
    Use,
    Other,
}

/// The item at `at`, past its attributes: the index past its end, and what it
/// is.
fn head<'a>(tokens: &[Token<'a>], at: usize) -> (usize, Head<'a>)
{
    let word = |index: usize| match tokens.get(index)
    {
        Some(Token::Word(word)) => *word,
        _ => "",
    };
    let ended = |block: Block| {
        let stop = item_stop(tokens, at, block);
        if tokens.get(stop) == Some(&Token::Mark(b'{'))
        {
            past_group(tokens, stop)
        }
        else
        {
            stop.saturating_add(1).min(tokens.len())
        }
    };
    let mut index = at;
    loop
    {
        let next = index.saturating_add(1);
        match word(index)
        {
            "pub" if tokens.get(next) == Some(&Token::Mark(b'(')) =>
            {
                index = past_group(tokens, next);
            }
            "const" if !matches!(word(next), "fn" | "unsafe" | "extern" | "async") =>
            {
                return (ended(Block::Inside), Head::Constant(word(next)));
            }
            "static" =>
            {
                let name = next.saturating_add(usize::from(word(next) == "mut"));
                return (ended(Block::Inside), Head::Constant(word(name)));
            }
            "extern" if matches!(tokens.get(next), Some(Token::Literal(_))) =>
            {
                index = next.saturating_add(1);
            }
            "pub" | "const" | "unsafe" | "async" | "default" | "safe" | "auto" => index = next,
            "fn" => return (ended(Block::Ends), Head::Function(word(next))),
            "mod" => return (ended(Block::Ends), Head::Module(word(next))),
            "trait" => return (ended(Block::Ends), Head::Impl(word(next))),
            "impl" =>
            {
                let end = ended(Block::Ends);
                let whole = tokens.get(index..end).unwrap_or_default();
                return (end, Head::Impl(implemented(whole)));
            }
            "struct" | "enum" | "union" | "type" =>
            {
                return (ended(Block::Ends), Head::Type(word(next)));
            }
            "use" => return (ended(Block::Inside), Head::Use),
            "macro_rules" =>
            {
                let name = index.saturating_add(2);
                return (ended(Block::Ends), Head::Macro(word(name)));
            }
            name if !name.is_empty() && tokens.get(next) == Some(&Token::Mark(b'!')) =>
            {
                return (ended(Block::Ends), Head::Call(name));
            }
            _ => return (ended(Block::Ends), Head::Other),
        }
    }
}

/// What the `use` items in an item's own body bring in.
#[derive(Default)]
struct Local
{
    imports: Imports,
    globs: BTreeSet<String>,
    covered: BTreeSet<String>,
}

/// Read the `use` items in the body of the item `whole`. Each holds in the block
/// it lies in, so a name also read outside it has a second meaning there.
fn local(whole: &[Token<'_>]) -> Local
{
    let mut out = Local::default();
    let mut blocks: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    let mut open: Vec<usize> = Vec::new();
    for (at, token) in whole.iter().enumerate()
    {
        match token
        {
            Token::Mark(b'{') => open.push(at),
            Token::Mark(b'}') => drop(open.pop()),
            // `use<'a>` in a return type captures, and imports nothing.
            Token::Word("use") if whole.get(at.saturating_add(1)) != Some(&Token::Mark(b'<')) =>
            {
                let rest = whole.get(at..).unwrap_or_default();
                let item = rest
                    .get(..item_stop(rest, 0, Block::Inside))
                    .unwrap_or_default();
                let mut brought = Imports::new();
                imported(item, &mut brought, &mut out.globs);
                let start = open.last().copied().unwrap_or(0);
                for (name, imports) in brought
                {
                    let block = (start, past_group(whole, start));
                    blocks.entry(name.clone()).or_default().push(block);
                    out.imports.entry(name).or_default().extend(imports);
                }
            }
            Token::Word(_) | Token::Literal(_) | Token::Mark(_) =>
            {}
        }
    }
    let within = |name: &String, blocks: &Vec<(usize, usize)>| {
        whole
            .iter()
            .enumerate()
            .filter(|(_, token)| token.is(name))
            .all(|(at, _)| {
                blocks
                    .iter()
                    .any(|(start, end)| (*start..*end).contains(&at))
            })
    };
    blocks.retain(|name, blocks| within(name, blocks));
    out.covered = blocks.into_keys().collect();
    out
}

/// Add to `imports` what the `use` item `whole` brings in. A path that ends in
/// `*` names nothing and adds its first segment to `globs`, and one through
/// `self` or `super` leaves its name, unless an `as` changes it, to the source it
/// is read in.
fn imported(whole: &[Token<'_>], imports: &mut Imports, globs: &mut BTreeSet<String>)
{
    let from = whole.iter().position(|t| t.is("use"));
    let tree = from.and_then(|at| whole.get(at.saturating_add(1)..));
    let mut trees: Vec<(Vec<&str>, &[Token<'_>])> = vec![(Vec::new(), tree.unwrap_or_default())];
    while let Some((mut path, mut rest)) = trees.pop()
    {
        let mut alias = None;
        while let Some((token, after)) = rest.split_first()
        {
            rest = after;
            match token
            {
                Token::Word("as") =>
                {
                    if let Some(Token::Word(name)) = after.first()
                    {
                        alias = Some(*name);
                    }
                    break;
                }
                Token::Word(segment) => path.push(segment),
                Token::Mark(b'{') =>
                {
                    // Each tree of the group, by the commas outside its groups.
                    let mut start = 0usize;
                    let mut at = 0usize;
                    while let Some(token) = after.get(at)
                    {
                        match token
                        {
                            Token::Mark(b'{') => at = past_group(after, at),
                            Token::Mark(b',' | b'}') =>
                            {
                                trees
                                    .push((path.clone(), after.get(start..at).unwrap_or_default()));
                                at = at.saturating_add(1);
                                start = at;
                                if *token == Token::Mark(b'}')
                                {
                                    break;
                                }
                            }
                            Token::Word(_) | Token::Literal(_) | Token::Mark(_) =>
                            {
                                at = at.saturating_add(1);
                            }
                        }
                    }
                    path.clear();
                    break;
                }
                Token::Mark(b'*') =>
                {
                    globs.extend(path.first().map(|r| (*r).to_owned()));
                    path.clear();
                    break;
                }
                Token::Literal(_) | Token::Mark(_) =>
                {}
            }
        }
        if path.last() == Some(&"self")
        {
            path.pop();
        }
        // `use krate as other;` has no segment before the name.
        let named = match path.as_slice()
        {
            [.., parent, name] if alias.is_some() || !matches!(*parent, "self" | "super") =>
            {
                Some((parent, name))
            }
            [name] if alias.is_some() => Some((name, name)),
            _ => None,
        };
        if let Some((parent, name)) = named
        {
            let import = Import {
                name: (*name).to_owned(),
                parent: (*parent).to_owned(),
                root: path.first().map_or_else(String::new, |r| (*r).to_owned()),
            };
            imports
                .entry(alias.unwrap_or(name).to_owned())
                .or_default()
                .push(import);
        }
    }
}

/// The type an `impl` is of: the first word after its `for`, or after its
/// generics when it has none.
fn implemented<'a>(tokens: &[Token<'a>]) -> &'a str
{
    let end = item_block(tokens).unwrap_or(tokens.len());
    let head = tokens.get(..end).unwrap_or_default();
    let from = head.iter().position(|t| t.is("for")).unwrap_or_else(|| {
        // Past `impl<..>`.
        let mut depth = 0usize;
        for (index, token) in head.iter().enumerate().skip(1)
        {
            match token
            {
                Token::Mark(b'<') => depth = depth.saturating_add(1),
                Token::Mark(b'>') => depth = depth.saturating_sub(1),
                _ if depth == 0 => return index.saturating_sub(1),
                Token::Word(_) | Token::Literal(_) | Token::Mark(_) =>
                {}
            }
        }
        0
    });
    // The last segment of the type's path, ahead of its generics.
    let mut name = "";
    for token in head.iter().skip(from.saturating_add(1))
    {
        match token
        {
            Token::Word("dyn" | "mut" | "where") | Token::Literal(_) | Token::Mark(b':' | b'&') =>
            {
            }
            Token::Word(word) => name = word,
            Token::Mark(_) => break,
        }
    }
    name
}

/// The index of the block that is the body of the item `whole`, past its
/// attributes; `None` when it has none.
fn item_block(whole: &[Token<'_>]) -> Option<usize>
{
    let stop = item_stop(whole, 0, Block::Ends);
    (whole.get(stop) == Some(&Token::Mark(b'{'))).then_some(stop)
}

/// Whether the constant `whole` has an integer type.
fn is_integer(whole: &[Token<'_>]) -> bool
{
    // Past the attributes and the visibility, which can hold a `::`.
    let mut at = 0usize;
    while whole.get(at) == Some(&Token::Mark(b'#'))
    {
        at = past_group(whole, at.saturating_add(1));
    }
    let typed = whole
        .iter()
        .enumerate()
        .skip(at)
        .skip_while(|(_, t)| !t.is("const") && !t.is("static"))
        .find(|(_, t)| **t == Token::Mark(b':'));
    typed.is_some_and(|(colon, _)| {
        let from = colon.saturating_add(1);
        matches!(
            whole.get(from..from.saturating_add(2)),
            Some([Token::Word(kind), Token::Mark(b'=')]) if INTEGERS.contains(kind)
        )
    })
}

/// The entries of the body of a macro's call `whole`, split at each `;` outside
/// a group, each as its first word and its text.
fn entries(whole: &[Token<'_>]) -> Vec<(String, String)>
{
    let open = whole
        .iter()
        .position(|t| matches!(t, Token::Mark(b'(' | b'[' | b'{')));
    let body = open.and_then(|open| {
        let end = past_group(whole, open).saturating_sub(1);
        whole.get(open.saturating_add(1)..end)
    });
    let mut rest = body.unwrap_or_default();
    let mut out = Vec::new();
    while !rest.is_empty()
    {
        let stop = item_stop(rest, 0, Block::Inside);
        let entry = rest.get(..stop).unwrap_or_default();
        if let Some(Token::Word(name)) = entry.first()
        {
            out.push(((*name).to_owned(), line(entry)));
        }
        rest = rest.get(stop.saturating_add(1)..).unwrap_or_default();
    }
    out
}

// ── Harnesses ─────────────────────────────────────────────────────────────────

/// A proof harness and what it is made of.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Harness
{
    /// Its source, relative to the root.
    source: String,
    /// Its module, from its source's own.
    module: Vec<String>,
    name: String,
    /// Each part, itself first: how a reason names it, and its text.
    parts: Vec<(String, String)>,
}

/// The module a source is: its file's name, or its directory's for a
/// `mod.rs`; none for a crate's root.
fn module_of(path: &str) -> Option<&str>
{
    let (dir, file) = path.rsplit_once('/').unwrap_or(("", path));
    match file.strip_suffix(".rs").unwrap_or(file)
    {
        "lib" | "main" => None,
        "mod" => dir.rsplit('/').next(),
        stem => Some(stem),
    }
}

/// The directory the out-of-line modules of a source lie in.
fn children_dir(path: &str) -> String
{
    let (dir, file) = path.rsplit_once('/').unwrap_or(("", path));
    match file.strip_suffix(".rs").unwrap_or(file)
    {
        "lib" | "main" | "mod" => dir.to_owned(),
        stem => format!("{dir}/{stem}"),
    }
}

/// Read the sources of the crate `crates` holds at `krate`, adding each to
/// `sources`.
fn read_crate(crates: &[Crate], krate: usize, sources: &mut Vec<Source>) -> Reader
{
    let own = crates.get(krate).map_or(&[][..], |c| &c.sources);
    let first = sources.len();
    let mut proof = vec![false; own.len()];
    // A source is proof code when the module that names it is; one round for
    // each level of modules, until no source is newly so.
    loop
    {
        let mut reader = Reader::default();
        sources.truncate(first);
        let mut found = proof.clone();
        for (index, (path, text)) in own.iter().enumerate()
        {
            let read = tokens(text);
            let scope = Scope {
                source: sources.len(),
                module: module_of(path).map(str::to_owned).into_iter().collect(),
                proof: proof.get(index).copied().unwrap_or(false),
            };
            reader.modules.extend(scope.module.iter().cloned());
            let own_module = scope.module.len();
            reader.read(&read, &scope, Inside::Module);
            let dir = children_dir(path);
            for module in std::mem::take(&mut reader.proof_sources)
            {
                let inner: Vec<&str> = module.split('/').skip(own_module).collect();
                let stem = format!("{dir}/{}", inner.join("/"));
                for (child, found) in own.iter().zip(&mut found)
                {
                    *found |=
                        child.0 == format!("{stem}.rs") || child.0 == format!("{stem}/mod.rs");
                }
            }
            sources.push(Source {
                path: path.clone(),
                krate,
                imports: std::mem::take(&mut reader.imports),
                globs: std::mem::take(&mut reader.globs),
                words: read
                    .iter()
                    .filter_map(|t| match t
                    {
                        Token::Word(word) => Some((*word).to_owned()),
                        Token::Literal(_) | Token::Mark(_) => None,
                    })
                    .collect(),
            });
        }
        if found == proof
        {
            return reader;
        }
        proof = found;
    }
}

/// The harnesses of the first of `crates`; the others are those it depends on.
fn harnesses(crates: &[Crate]) -> Vec<Harness>
{
    let mut sources = Vec::new();
    let mut items = Vec::new();
    let mut modules = Vec::new();
    for krate in 0..crates.len()
    {
        let mut reader = read_crate(crates, krate, &mut sources);
        reader.expand();
        items.append(&mut reader.items);
        modules.push(reader.modules);
    }
    assemble(&items, &sources, crates, &modules)
}

/// Each harness of the first crate with the parts it reaches among `items`,
/// those of every crate.
fn assemble(
    items: &[Item],
    sources: &[Source],
    crates: &[Crate],
    modules: &[BTreeSet<String>],
) -> Vec<Harness>
{
    let mut named: BTreeMap<&str, Vec<&Item>> = BTreeMap::new();
    for item in items.iter().filter(|i| i.kind != Kind::Harness)
    {
        named.entry(&item.name).or_default().push(item);
    }
    let index = Names::new(named, sources, crates, modules);
    let label = |item: &Item| {
        let path = sources.get(item.source).map_or("", |s| s.path.as_str());
        format!("`{}` of {path}", item.name)
    };
    items
        .iter()
        .filter(|item| item.kind == Kind::Harness && index.crate_of(item) == 0)
        .map(|harness| {
            let mut reached: Vec<&Item> = vec![harness];
            let mut next = 0usize;
            while let Some(item) = reached.get(next).copied()
            {
                next = next.saturating_add(1);
                for read in &item.reads
                {
                    for part in index.resolve(item, read)
                    {
                        if part.kind != Kind::Other
                            && !reached.iter().any(|r| std::ptr::eq(*r, part))
                        {
                            reached.push(part);
                        }
                    }
                }
            }
            Harness {
                source: sources
                    .get(harness.source)
                    .map_or_else(String::new, |s| s.path.clone()),
                module: harness.module.clone(),
                name: harness.name.clone(),
                parts: reached.iter().map(|i| (label(i), i.text.clone())).collect(),
            }
        })
        .collect()
}

/// How many re-exports a name is followed through.
const REEXPORTS: usize = 6;

/// What a name can mean in the crates read.
struct Names<'a>
{
    /// The items but the harnesses, by name.
    named: BTreeMap<&'a str, Vec<&'a Item>>,
    sources: &'a [Source],
    crates: &'a [Crate],
    /// Each crate's modules.
    modules: &'a [BTreeSet<String>],
    /// Each name an `as` of any source gives, with what it renames.
    aliases: BTreeMap<&'a str, BTreeSet<&'a str>>,
    /// Each crate's [`Reach`].
    reach: Vec<Reach>,
}

/// The crates whose names can be read without naming the crate.
#[derive(Clone, Debug, Default)]
struct Reach
{
    crates: BTreeSet<usize>,
    /// Whether a path leads nowhere the sources tell, so into any crate.
    lost: bool,
}

/// The items a path gives; `None` when the sources do not settle it.
type Settled<'a> = Option<Vec<&'a Item>>;

/// What several paths of one name give together; one that is not settled leaves
/// the name unsettled.
fn together<'a>(paths: impl Iterator<Item = Settled<'a>>) -> Settled<'a>
{
    let paths: Vec<Vec<&Item>> = paths.collect::<Option<_>>()?;
    (!paths.is_empty()).then(|| paths.concat())
}

impl<'a> Names<'a>
{
    fn new(
        named: BTreeMap<&'a str, Vec<&'a Item>>,
        sources: &'a [Source],
        crates: &'a [Crate],
        modules: &'a [BTreeSet<String>],
    ) -> Self
    {
        let mut aliases: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let local = named.values().flatten().map(|i| &i.imports);
        for (name, imports) in sources.iter().map(|s| &s.imports).chain(local).flatten()
        {
            for import in imports.iter().filter(|i| i.name != *name)
            {
                aliases.entry(name).or_default().insert(&import.name);
            }
        }
        let mut out = Names {
            named,
            sources,
            crates,
            modules,
            aliases,
            reach: Vec::new(),
        };
        out.reach = (0..crates.len())
            .map(|krate| out.reachable(krate))
            .collect();
        out
    }

    /// The place of the crate `item` lies in.
    fn crate_of(&self, item: &Item) -> usize
    {
        self.krate(item.source)
    }

    /// The place of the crate the source at `source` is of.
    fn krate(&self, source: usize) -> usize
    {
        self.sources.get(source).map_or(0, |s| s.krate)
    }

    /// The items named `name`.
    fn all(&self, name: &str) -> &[&'a Item]
    {
        self.named.get(name).map_or(&[], Vec::as_slice)
    }

    /// What the source at `source` imports as `name`.
    fn imports(&self, source: usize, name: &str) -> &'a [Import]
    {
        self.sources
            .get(source)
            .and_then(|s| s.imports.get(name))
            .map_or(&[], Vec::as_slice)
    }

    /// The names an item read as `name` can have where it is defined: `name`,
    /// and each an `as` renames to one of these.
    fn meant<'n>(&'n self, name: &'n str) -> BTreeSet<&'n str>
    {
        let mut out = BTreeSet::from([name]);
        let mut next = vec![name];
        while let Some(name) = next.pop()
        {
            for renamed in self.aliases.get(name).into_iter().flatten()
            {
                if out.insert(renamed)
                {
                    next.push(renamed);
                }
            }
        }
        out
    }

    /// The crates a path of the source at `source` that begins with `segment`
    /// can lead into, each with whether the segment is the crate's own name;
    /// none for a crate that is not read.
    fn led_to(&self, segment: &str, source: usize, depth: usize) -> Vec<(usize, bool)>
    {
        let own = self.krate(source);
        if RELATIVE.contains(&segment)
        {
            return vec![(own, false)];
        }
        let mut out = Vec::new();
        out.extend(
            self.crates
                .get(own)
                .and_then(|c| c.externs.get(segment))
                .map(|c| (*c, true)),
        );
        if self.declares(own, segment)
        {
            out.push((own, false));
        }
        if let Some(depth) = depth.checked_sub(1)
        {
            for import in self.imports(source, segment)
            {
                let leads = self.led_to(&import.root, source, depth);
                out.extend(leads.into_iter().map(|(c, _)| (c, false)));
            }
        }
        // A type of the crate, which the sources need not import.
        if out.is_empty() && segment.starts_with(|c: char| c.is_ascii_uppercase())
        {
            out.push((own, false));
        }
        out
    }

    /// Whether the crate `krate` declares a module `name`.
    fn declares(&self, krate: usize, name: &str) -> bool
    {
        self.modules.get(krate).is_some_and(|m| m.contains(name))
    }

    /// Whether a path of the source at `source` that begins with `segment` leads
    /// into a crate outside the tree, by that crate's name or by an import of
    /// the source or of `body`. Asked of one that leads into none that is read.
    fn leaves(&self, segment: &str, source: usize, body: &Imports, depth: usize) -> bool
    {
        let outside = self.crates.get(self.krate(source)).map(|c| &c.outside);
        if OUTSIDE.contains(&segment)
            || INTEGERS.contains(&segment)
            || outside.is_some_and(|o| o.contains(segment))
        {
            return true;
        }
        let Some(depth) = depth.checked_sub(1)
        else
        {
            return false;
        };
        let mut imports = body
            .get(segment)
            .into_iter()
            .flatten()
            .chain(self.imports(source, segment))
            .peekable();
        imports.peek().is_some() && imports.all(|i| self.leaves(&i.root, source, body, depth))
    }

    /// The items named `name` in the module `module` of the crate `krate`, or,
    /// when it holds none, those a source of that module imports the name from.
    fn exported(&self, krate: usize, module: &str, name: &str, depth: usize) -> Settled<'a>
    {
        let found: Vec<&Item> = self
            .all(name)
            .iter()
            .filter(|i| self.crate_of(i) == krate)
            .filter(|i| i.module.last().map_or("crate", String::as_str) == module)
            .copied()
            .collect();
        if !found.is_empty()
        {
            return Some(found);
        }
        let depth = depth.checked_sub(1)?;
        let passed = self
            .sources
            .iter()
            .enumerate()
            .filter(|(_, s)| s.krate == krate && module_of(&s.path).unwrap_or("crate") == module)
            .flat_map(|(at, _)| self.imports(at, name).iter().map(move |i| (at, i)))
            // A second module of the same name that imports the name from the
            // first says nothing of where it comes from.
            .filter(|(_, i)| i.parent != module || i.name != name);
        together(passed.map(|(at, import)| self.given(import, at, depth)))
    }

    /// What `reader` can mean by `name` as an import: its own body's, and its
    /// source's unless every use of the name lies where the body imports it.
    fn imports_of<'r>(&self, reader: &'r Item, name: &str) -> Vec<&'r Import>
    where
        'a: 'r,
    {
        let source = if reader.covered.contains(name)
        {
            &[]
        }
        else
        {
            self.imports(reader.source, name)
        };
        let body = reader.imports.get(name).into_iter().flatten();
        body.chain(source).collect()
    }

    /// [`Names::led_to`] for a path `reader` reads, which an import in its own
    /// body can begin.
    fn led_by(&self, reader: &Item, segment: &str, depth: usize) -> Vec<(usize, bool)>
    {
        let mut out = Vec::new();
        if let Some((local, depth)) = reader.imports.get(segment).zip(depth.checked_sub(1))
        {
            for import in local
            {
                let leads = self.led_by(reader, &import.root, depth);
                out.extend(leads.into_iter().map(|(krate, _)| (krate, false)));
            }
        }
        if out.is_empty() || !reader.covered.contains(segment)
        {
            out.extend(self.led_to(segment, reader.source, REEXPORTS));
        }
        out
    }

    /// [`Names::leaves`] for a path `reader` reads.
    fn left_by(&self, reader: &Item, segment: &str) -> bool
    {
        self.leaves(segment, reader.source, &reader.imports, REEXPORTS)
    }

    /// The items `import`, of the source at `source`, brings in.
    fn given(&self, import: &Import, source: usize, depth: usize) -> Settled<'a>
    {
        let leads = self.led_to(&import.root, source, REEXPORTS);
        if leads.is_empty()
        {
            return self
                .leaves(&import.root, source, &Imports::new(), REEXPORTS)
                .then(Vec::new);
        }
        self.brought(import, leads, source, depth)
    }

    /// The items `import`, of the source at `source`, brings in from the crates
    /// `leads` its path leads into.
    fn brought(
        &self,
        import: &Import,
        leads: Vec<(usize, bool)>,
        source: usize,
        depth: usize,
    ) -> Settled<'a>
    {
        together(leads.into_iter().map(|(krate, named)| {
            let whole = named && import.parent == import.root;
            let module = if whole { "crate" } else { &import.parent };
            self.sought(krate, module, &import.name, source, depth)
        }))
    }

    /// [`Names::exported`], and for a crate other than the source's, when that
    /// settles nothing, every item so named that the crate can re-export by `*`.
    fn sought(
        &self,
        krate: usize,
        module: &str,
        name: &str,
        source: usize,
        depth: usize,
    ) -> Settled<'a>
    {
        self.exported(krate, module, name, depth).or_else(|| {
            let reach = self.reach.get(krate)?;
            if krate == self.krate(source) || reach.lost
            {
                return None;
            }
            let all: Vec<&Item> = self
                .all(name)
                .iter()
                .filter(|i| reach.crates.contains(&self.crate_of(i)))
                .copied()
                .collect();
            (!all.is_empty()).then_some(all)
        })
    }

    /// What the sources of `krate` can read without naming a crate: its own
    /// names, and those of each crate it imports from by `*`.
    fn reachable(&self, krate: usize) -> Reach
    {
        let mut out = Reach {
            crates: BTreeSet::from([krate]),
            lost: false,
        };
        let mut next = vec![krate];
        while let Some(krate) = next.pop()
        {
            for (at, source) in self.sources.iter().enumerate()
            {
                if source.krate != krate
                {
                    continue;
                }
                for glob in &source.globs
                {
                    let leads = self.led_to(glob, at, REEXPORTS);
                    out.lost |=
                        leads.is_empty() && !self.leaves(glob, at, &Imports::new(), REEXPORTS);
                    for (led, _) in leads
                    {
                        if out.crates.insert(led)
                        {
                            next.push(led);
                        }
                    }
                }
            }
        }
        out
    }

    /// Add to `reach` what a path of `reader` that begins with `segment` reaches.
    fn widen(&self, reach: &mut Reach, reader: &Item, segment: &str)
    {
        let leads = self.led_by(reader, segment, REEXPORTS);
        reach.lost |= leads.is_empty() && !self.left_by(reader, segment);
        for led in leads.iter().filter_map(|(krate, _)| self.reach.get(*krate))
        {
            reach.crates.extend(&led.crates);
            reach.lost |= led.lost;
        }
    }

    /// Every item `reader` can mean by `read`, whose path or import reaches
    /// `reach` and is settled no further: each so named, there or where an `as`
    /// renames it, of its own crate and of those reached, and of any other each
    /// constant. A function of another crate's proof code is a part only where a
    /// path or an import can lead to it.
    fn anywhere(&self, reader: &Item, read: &Read, reach: &Reach) -> Vec<&'a Item>
    {
        let own = self.crate_of(reader);
        self.meant(&read.name)
            .into_iter()
            .flat_map(|name| self.all(name))
            .filter(|i| !std::ptr::eq(**i, reader))
            .filter(|i| match i.kind
            {
                Kind::Method => read.method || read.root.is_some(),
                Kind::Harness | Kind::Proof | Kind::Bound | Kind::Other => !read.method,
            })
            .filter(|i| {
                let krate = self.crate_of(i);
                i.kind == Kind::Bound || reach.lost || krate == own || reach.crates.contains(&krate)
            })
            .copied()
            .collect()
    }

    /// The items `reader` can mean by `read` when neither its path nor
    /// `imports`, the imports of its name, settle which. A name no import gives
    /// is one `reader` can read without naming its crate, of a module its source
    /// names if there is one; else [`Names::anywhere`].
    fn doubted(&self, reader: &Item, read: &Read, imports: &[&Import]) -> Vec<&'a Item>
    {
        let own = self.reach.get(self.crate_of(reader));
        let mut reach = own.cloned().unwrap_or_default();
        for segment in reader.globs.iter().chain(imports.iter().map(|i| &i.root))
        {
            self.widen(&mut reach, reader, segment);
        }
        let mut near = self.kept(reader, read, &|i| reach.crates.contains(&self.crate_of(i)));
        if !imports.is_empty() || reach.lost || near.is_empty()
        {
            return self.anywhere(reader, read, &reach);
        }
        let words = self.sources.get(reader.source).map(|s| &s.words);
        let named = |i: &&Item| {
            let module = i.module.last();
            module.is_some_and(|m| words.is_some_and(|w| w.contains(m)))
        };
        if near.iter().any(named)
        {
            near.retain(named);
        }
        near
    }

    /// Whether `reader` can mean `item` by `read`, by what the item is. A
    /// constant of a type is read only through the type, or in its source, and a
    /// constant read through a type is none of a module's.
    fn fits(reader: &Item, read: &Read, item: &Item) -> bool
    {
        let typed = read
            .through
            .as_ref()
            .is_some_and(|t| t.starts_with(|c: char| c.is_ascii_uppercase()));
        match item.kind
        {
            _ if std::ptr::eq(item, reader) => false,
            Kind::Method => read.method || read.root.is_some(),
            Kind::Bound =>
            {
                !read.method
                    && (item.module.last() == read.through.as_ref()
                        || (!typed && (!item.member || item.source == reader.source)))
            }
            Kind::Harness | Kind::Proof | Kind::Other => !read.method,
        }
    }

    /// Those of `found` that `reader` can mean by `read`; items of which it can
    /// mean none settle nothing.
    fn fitting(reader: &Item, read: &Read, found: Settled<'a>) -> Settled<'a>
    {
        let mut found = found?;
        let none = found.is_empty();
        found.retain(|i| Self::fits(reader, read, i));
        (none || !found.is_empty()).then_some(found)
    }

    /// The items of the name `read` has that `reader` can mean and `tier`
    /// holds of.
    fn kept(&self, reader: &Item, read: &Read, tier: &dyn Fn(&Item) -> bool) -> Vec<&'a Item>
    {
        self.all(&read.name)
            .iter()
            .filter(|i| Self::fits(reader, read, i) && tier(i))
            .copied()
            .collect()
    }

    /// Whether `item` lies in a module its source declares in line.
    fn inline(&self, item: &Item) -> bool
    {
        let source = self.sources.get(item.source);
        let own = source.is_some_and(|s| module_of(&s.path).is_some());
        item.module.len() > usize::from(own).saturating_add(usize::from(item.member))
    }

    /// The items `imports`, what `reader` can mean by the name `read` has,
    /// bring in.
    fn imported(&self, reader: &Item, read: &Read, imports: &[&Import]) -> Settled<'a>
    {
        let given = imports.iter().map(|import| {
            let leads = self.led_by(reader, &import.root, REEXPORTS);
            if leads.is_empty()
            {
                return self.left_by(reader, &import.root).then(Vec::new);
            }
            self.brought(import, leads, reader.source, REEXPORTS)
        });
        Self::fitting(reader, read, together(given))
    }

    /// The items that `reader` can mean by `read`. One read by a path is that
    /// of the module, the type or the crate the path leads through
    /// ([`Names::along`]). Any other is of the reader's module, else of a module
    /// an import takes the name from, else of its source, else what
    /// [`Names::doubted`] gives. An import hides nothing but where it holds: one
    /// in a block of the reader's body adds to what the name means outside it,
    /// and one of the source to what the source's other modules hold.
    fn resolve(&self, reader: &Item, read: &Read) -> Vec<&'a Item>
    {
        if let Some(root) = read.root.as_deref().filter(|r| *r != "Self")
        {
            return self.along(reader, read, root);
        }
        let named = !read.method && read.root.is_none();
        let covered = named && reader.covered.contains(&read.name);
        let local = named && reader.imports.contains_key(&read.name);
        let here = self.kept(reader, read, &|i| {
            !covered && i.source == reader.source && i.module == reader.module
        });
        if !here.is_empty() && !local
        {
            return here;
        }
        let same = self.kept(reader, read, &|i| !covered && i.source == reader.source);
        let imports = if named
        {
            self.imports_of(reader, &read.name)
        }
        else
        {
            Vec::new()
        };
        if imports.is_empty()
        {
            return if same.is_empty()
            {
                self.doubted(reader, read, &[])
            }
            else
            {
                same
            };
        }
        let Some(mut found) = self.imported(reader, read, &imports)
        else
        {
            return self.doubted(reader, read, &imports);
        };
        // Outside the block, the name is one its source or a `*` gives.
        if local
            && !covered
            && same.is_empty()
            && self.imports(reader.source, &read.name).is_empty()
        {
            found.extend(self.doubted(reader, read, &[]));
        }
        found.extend(same);
        found
    }

    /// The items that `reader` can mean by `read`, whose path begins with
    /// `root`: those of the module, the type or the crate it leads through, or,
    /// when the sources do not settle which, every item so named.
    fn along(&self, reader: &Item, read: &Read, root: &str) -> Vec<&'a Item>
    {
        let leads = self.led_by(reader, root, REEXPORTS);
        if leads.is_empty() && self.left_by(reader, root)
        {
            return Vec::new();
        }
        let Some(through) = read.through.as_deref()
        else
        {
            // By `self` or `super`: a module of this source, unless the reader
            // lies in the source's own, whose parent another source is.
            let imports = self.imports_of(reader, &read.name);
            let mut found = self.kept(reader, read, &|i| i.source == reader.source);
            let given = self.imported(reader, read, &imports);
            let doubt = given.is_none() && !imports.is_empty();
            found.extend(given.unwrap_or_default());
            if doubt || found.is_empty() || !self.inline(reader)
            {
                return self.doubted(reader, read, &imports);
            }
            return found;
        };
        // A module or a type imported under another name is read through its own.
        let renamed = self.imports_of(reader, through);
        let own = self.crate_of(reader);
        let mut targets: Vec<(usize, &str)> = Vec::new();
        if through == root && !renamed.is_empty()
        {
            for import in &renamed
            {
                for (krate, named) in self.led_by(reader, &import.root, REEXPORTS)
                {
                    let whole = named && import.parent == import.root && import.name == import.root;
                    targets.push((krate, if whole { "crate" } else { &import.name }));
                }
            }
            // A module of the crate so named can be the one read, where an
            // import another module of the source makes does not hold.
            if self.declares(own, through) && !reader.covered.contains(through)
            {
                targets.push((own, through));
            }
        }
        else
        {
            targets.extend(leads.iter().map(|(krate, named)| {
                let whole = *named && through == root;
                (*krate, if whole { "crate" } else { through })
            }));
        }
        let found = together(targets.iter().map(|(krate, module)| {
            self.sought(*krate, module, &read.name, reader.source, REEXPORTS)
        }));
        Self::fitting(reader, read, found).unwrap_or_else(|| {
            let mut reach = Reach::default();
            self.widen(&mut reach, reader, root);
            self.anywhere(reader, read, &reach)
        })
    }
}

// ── The change ────────────────────────────────────────────────────────────────

/// A harness a change owes a local run of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owed
{
    /// The package that holds it.
    pub package: String,
    /// Its path in the crate from its source's module, which
    /// `cargo xtask kani --harness` finds it by.
    pub path: String,
    pub name: String,
    /// What the change did to it.
    pub why: String,
}

impl Owed
{
    /// The command that runs it.
    #[must_use]
    pub fn command(&self) -> String
    {
        format!(
            "cargo xtask kani --component {} --harness {}",
            self.package, self.path
        )
    }
}

/// The harnesses of `head`, a crate named `package`, that differ from `base`'s.
/// A harness is compared with the base's of the same path, or, when it moved,
/// with one of the same name whose path the head no longer holds.
fn changed(package: &str, base: &[Harness], head: &[Harness]) -> Vec<Owed>
{
    let same = |a: &Harness, b: &Harness| a.module == b.module && a.name == b.name;
    let mut owed = Vec::new();
    for harness in head
    {
        let before = base
            .iter()
            .find(|b| same(b, harness) && b.source == harness.source)
            .or_else(|| {
                base.iter().find(|b| {
                    b.name == harness.name
                        && !head.iter().any(|h| same(h, b) && h.source == b.source)
                })
            });
        let Some(why) = difference(before, harness)
        else
        {
            continue;
        };
        let mut path = harness.module.clone();
        path.push(harness.name.clone());
        owed.push(Owed {
            package: package.to_owned(),
            path: path.join("::"),
            name: harness.name.clone(),
            why,
        });
    }
    owed
}

/// What the change did to `harness`, which was `before`; `None` for nothing.
fn difference(before: Option<&Harness>, harness: &Harness) -> Option<String>
{
    let Some(before) = before
    else
    {
        return Some(format!("added in {}", harness.source));
    };
    let texts = |h: &Harness| -> BTreeSet<String> {
        h.parts.iter().map(|(_, text)| text.clone()).collect()
    };
    let (then, now) = (texts(before), texts(harness));
    if then == now
    {
        return None;
    }
    let own = |h: &Harness| h.parts.first().map(|(_, text)| text.clone());
    if own(before) != own(harness)
    {
        return Some(format!("changed in {}", harness.source));
    }
    let part = harness
        .parts
        .iter()
        .find(|(_, text)| !then.contains(text))
        .or_else(|| before.parts.iter().find(|(_, text)| !now.contains(text)));
    part.map(|(label, _)| format!("the change alters {label}, which it reads"))
}

// ── The repository ────────────────────────────────────────────────────────────

/// The tree a change ends in.
#[derive(Clone, Copy, Debug)]
pub enum Tree<'a>
{
    /// The checkout's tracked files as they are on disk.
    Work,
    /// A commit's.
    Commit(&'a str),
}

impl Tree<'_>
{
    /// The tree's files.
    fn files(self, root: &Path) -> Result<BTreeSet<String>>
    {
        let list = match self
        {
            Tree::Work => affected::git(root, &["ls-files", "-z"])?,
            Tree::Commit(commit) =>
            {
                affected::git(root, &["ls-tree", "-r", "-z", "--name-only", commit])?
            }
        };
        Ok(list
            .split('\0')
            .filter(|f| !f.is_empty())
            .filter(|f| matches!(self, Tree::Commit(_)) || root.join(f).is_file())
            .map(str::to_owned)
            .collect())
    }

    /// The text of each of `files`, with its path.
    fn texts(self, root: &Path, files: &[&String]) -> Result<Vec<(String, String)>>
    {
        match self
        {
            Tree::Work => files
                .iter()
                .map(|file| {
                    let path = root.join(file);
                    let text = std::fs::read(&path)
                        .with_context(|| format!("reading {}", path.display()))?;
                    Ok(((*file).clone(), String::from_utf8_lossy(&text).into_owned()))
                })
                .collect(),
            Tree::Commit(commit) => blobs(root, commit, files),
        }
    }

    /// The files that declare a harness.
    fn harnessed(self, root: &Path) -> Result<Vec<String>>
    {
        let mut args = vec!["grep", "-l", "-z", "-E", HARNESS_PATTERN];
        if let Tree::Commit(commit) = self
        {
            args.push(commit);
        }
        args.extend(["--", "*.rs"]);
        let output = Command::new("git")
            .args(&args)
            .current_dir(root)
            .output()
            .context("failed to launch git grep")?;
        // `git grep` exits 1 when nothing matches.
        if !matches!(output.status.code(), Some(0 | 1))
        {
            bail!(
                "git grep failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let prefix = match self
        {
            Tree::Work => String::new(),
            Tree::Commit(commit) => format!("{commit}:"),
        };
        Ok(String::from_utf8_lossy(&output.stdout)
            .split('\0')
            .filter(|f| !f.is_empty())
            .map(|f| f.strip_prefix(prefix.as_str()).unwrap_or(f).to_owned())
            .collect())
    }
}

/// The text of each of `files` at `commit`, with its path, from one
/// `git cat-file --batch`.
fn blobs(root: &Path, commit: &str, files: &[&String]) -> Result<Vec<(String, String)>>
{
    let mut child = Command::new("git")
        .args(["cat-file", "--batch"])
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("failed to launch git cat-file")?;
    let mut input = child.stdin.take().context("git cat-file has no stdin")?;
    let mut asked = String::new();
    for file in files
    {
        asked.push_str(commit);
        asked.push(':');
        asked.push_str(file);
        asked.push('\n');
    }
    // Written beside the read, since git answers while it is still asked.
    let writer = std::thread::spawn(move || input.write_all(asked.as_bytes()));
    let output = child.wait_with_output().context("reading git cat-file")?;
    let written = writer.join().is_ok_and(|r| r.is_ok());
    if !written || !output.status.success()
    {
        bail!("git cat-file --batch failed at {commit}");
    }
    let mut rest = output.stdout.as_slice();
    let mut out = Vec::new();
    for file in files
    {
        // `<object> blob <size>`, a newline, the text, a newline.
        let parsed = rest.iter().position(|b| *b == b'\n').and_then(|end| {
            let header = String::from_utf8_lossy(rest.get(..end)?).into_owned();
            let size: usize = header
                .strip_suffix(' ')
                .unwrap_or(&header)
                .rsplit(' ')
                .next()?
                .parse()
                .ok()?;
            let from = end.checked_add(1)?;
            let to = from.checked_add(size)?;
            Some((rest.get(from..to)?, rest.get(to.checked_add(1)?..)?))
        });
        let Some((text, after)) = parsed
        else
        {
            bail!("git cat-file --batch gave no text of {file} at {commit}");
        };
        out.push(((*file).clone(), String::from_utf8_lossy(text).into_owned()));
        rest = after;
    }
    Ok(out)
}

/// Whether `path` is a Rust source.
fn is_rust(path: &str) -> bool
{
    Path::new(path).extension().is_some_and(|e| e == "rs")
}

/// The packages of a tree, by directory, each with its manifest.
struct Packages
{
    files: BTreeSet<String>,
    manifests: BTreeMap<String, Manifest>,
}

/// What a package's manifest says.
struct Manifest
{
    name: String,
    /// The name of its library, when it gives one.
    library: Option<String>,
    /// The packages it depends on by path.
    deps: Vec<Dependency>,
}

/// A dependency of a manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Dependency
{
    /// Its key, the name sources use unless its library has another.
    key: String,
    /// The directory of its package, when the entry gives a path.
    dir: Option<String>,
    /// Whether the key renames the package.
    renamed: bool,
    /// Whether the entry is that of the workspace's manifest.
    inherited: bool,
    /// Whether it is one of the package's tests alone.
    dev: bool,
}

impl Packages
{
    fn load(root: &Path, tree: Tree<'_>) -> Result<Self>
    {
        let files = tree.files(root)?;
        let paths: Vec<&String> = files
            .iter()
            .filter(|f| f.ends_with("/Cargo.toml"))
            .collect();
        let top = "Cargo.toml".to_owned();
        let shared = if files.contains(&top)
        {
            tree.texts(root, &[&top])?
        }
        else
        {
            Vec::new()
        };
        let shared: Vec<Dependency> = shared
            .iter()
            .flat_map(|(path, text)| dependencies(path, text))
            .collect();
        let mut manifests = BTreeMap::new();
        for (path, text) in tree.texts(root, &paths)?
        {
            let dir = path.strip_suffix("/Cargo.toml").unwrap_or(&path).to_owned();
            if let Some(manifest) = manifest(&path, &text, &shared)
            {
                manifests.insert(dir, manifest);
            }
        }
        Ok(Self { files, manifests })
    }

    /// The directory of the package that holds `file`: the deepest.
    fn dir_of(&self, file: &str) -> Option<&str>
    {
        let mut dir = file;
        while let Some((parent, _)) = dir.rsplit_once('/')
        {
            if let Some((found, _)) = self.manifests.get_key_value(parent)
            {
                return Some(found);
            }
            dir = parent;
        }
        None
    }

    /// The directory of the package named `name`.
    fn dir_named(&self, name: &str) -> Option<&str>
    {
        self.manifests
            .iter()
            .find(|(_, m)| m.name == name)
            .map(|(dir, _)| dir.as_str())
    }

    /// The Rust sources of the package in `dir`.
    fn sources(&self, dir: &str) -> Vec<&String>
    {
        self.files
            .iter()
            .filter(|f| is_rust(f) && self.dir_of(f) == Some(dir))
            .collect()
    }

    /// The directories of the package in `dir` and of those it depends on by
    /// path, directly or through another, itself first. What a dependency needs
    /// for its own tests is none of them.
    fn closure(&self, dir: &str) -> Vec<&str>
    {
        let mut out: Vec<&str> = Vec::new();
        out.extend(self.manifests.get_key_value(dir).map(|(d, _)| d.as_str()));
        let mut next = 0usize;
        while let Some(manifest) = out.get(next).and_then(|d| self.manifests.get(*d))
        {
            for dep in manifest.deps.iter().filter(|d| next == 0 || !d.dev)
            {
                if let Some(dir) = &dep.dir
                    && !out.contains(&dir.as_str())
                    && self.manifests.contains_key(dir)
                {
                    out.push(dir);
                }
            }
            next = next.saturating_add(1);
        }
        out
    }

    /// The harnesses of the package in `dir`.
    fn harnesses(&self, root: &Path, tree: Tree<'_>, dir: &str) -> Result<Vec<Harness>>
    {
        let dirs = self.closure(dir);
        let place = |dir: &str| dirs.iter().position(|d| *d == dir);
        let mut crates = Vec::new();
        for dir in &dirs
        {
            let mut externs = BTreeMap::new();
            let mut outside = BTreeSet::new();
            if let Some(manifest) = self.manifests.get(*dir)
            {
                externs.extend(place(dir).map(|at| (manifest.linked_as(), at)));
                for dep in &manifest.deps
                {
                    let Some(dir) = &dep.dir
                    else
                    {
                        outside.insert(dep.key.replace('-', "_"));
                        continue;
                    };
                    let given = self.manifests.get(dir).and_then(|m| m.library.clone());
                    let name = given
                        .filter(|_| !dep.renamed)
                        .unwrap_or_else(|| dep.key.replace('-', "_"));
                    externs.extend(place(dir).map(|at| (name, at)));
                }
            }
            crates.push(Crate {
                sources: tree.texts(root, &self.sources(dir))?,
                externs,
                outside,
            });
        }
        Ok(harnesses(&crates))
    }
}

impl Manifest
{
    /// The name the package's own tests and binaries call its library.
    fn linked_as(&self) -> String
    {
        self.library
            .clone()
            .unwrap_or_else(|| self.name.replace('-', "_"))
    }
}

/// The value of the key `key` in `text`, a line of a table or an inline table.
fn value<'a>(text: &'a str, key: &str) -> Option<&'a str>
{
    text.split(['{', ',', '}']).find_map(|entry| {
        let (name, value) = entry.split_once('=')?;
        (name.trim() == key).then(|| value.trim().trim_matches('"'))
    })
}

/// The dependencies the manifest `text` at `path` declares, in each table of
/// them: an inline table, a dotted key, or a table of the dependency's own.
fn dependencies(path: &str, text: &str) -> Vec<Dependency>
{
    let mut out: Vec<Dependency> = Vec::new();
    let mut take = |key: &str, dev: bool, text: &str| {
        let key = key.trim().trim_matches('"');
        let at = out.iter().position(|d| d.key == key && d.dev == dev);
        let at = at.unwrap_or_else(|| {
            out.push(Dependency {
                key: key.to_owned(),
                dev,
                ..Dependency::default()
            });
            out.len().saturating_sub(1)
        });
        if let Some(dep) = out.get_mut(at)
        {
            if let Some(dir) = value(text, "path")
            {
                dep.dir = crate::embeds::resolve(path, dir);
            }
            dep.renamed |= value(text, "package").is_some();
            dep.inherited |= value(text, "workspace") == Some("true");
        }
    };
    let mut table = "";
    for line in text.lines().map(str::trim)
    {
        if line.starts_with('[')
        {
            table = line.trim_matches(['[', ']']);
            continue;
        }
        let Some((left, right)) = line.split_once('=').filter(|_| !line.starts_with('#'))
        else
        {
            continue;
        };
        let dev = table.contains("dev-dependencies");
        if let Some((_, key)) = table.rsplit_once("dependencies.")
        {
            take(key, dev, line);
        }
        else if table.ends_with("dependencies")
        {
            match left.split_once('.')
            {
                Some((key, field)) => take(key, dev, &format!("{field}={right}")),
                None => take(left, dev, right),
            }
        }
    }
    out
}

/// What the manifest `text` at `path` says, with the entries of `shared`, the
/// workspace's dependencies, for those it inherits; `None` for one that names
/// no package.
fn manifest(path: &str, text: &str, shared: &[Dependency]) -> Option<Manifest>
{
    let named = |wanted: &str| {
        let mut table = "";
        text.lines().map(str::trim).find_map(|line| {
            if line.starts_with('[')
            {
                table = line;
            }
            value(line, "name")
                .filter(|_| table == wanted)
                .map(str::to_owned)
        })
    };
    let mut deps = dependencies(path, text);
    for dep in deps.iter_mut().filter(|d| d.inherited)
    {
        if let Some(entry) = shared.iter().find(|s| s.key == dep.key)
        {
            dep.dir.clone_from(&entry.dir);
            dep.renamed |= entry.renamed;
        }
    }
    deps.retain(|d| d.dir.is_some());
    Some(Manifest {
        name: named("[package]")?,
        library: named("[lib]"),
        deps,
    })
}

/// The harnesses the change from the commit `base` to `head` owes a local run
/// of, by package and path.
///
/// # Errors
/// A tree that cannot be read from the checkout at `root`.
pub fn owed(root: &Path, base: &str, head: Tree<'_>) -> Result<Vec<Owed>>
{
    let mut args = vec!["diff", "--name-only", "--no-renames", "-z", base];
    if let Tree::Commit(commit) = head
    {
        args.push(commit);
    }
    args.push("--");
    let diff = affected::git(root, &args)?;
    let sources: Vec<&str> = diff.split('\0').filter(|f| is_rust(f)).collect();
    if sources.is_empty()
    {
        return Ok(Vec::new());
    }
    let before = Tree::Commit(base);
    let (then, now) = (Packages::load(root, before)?, Packages::load(root, head)?);
    let touched: BTreeSet<&str> = sources
        .iter()
        .flat_map(|f| [then.dir_of(f), now.dir_of(f)])
        .flatten()
        .collect();
    let holding: Vec<String> = head.harnessed(root)?;
    let dirs: BTreeSet<&str> = holding.iter().filter_map(|f| now.dir_of(f)).collect();
    let mut owed = Vec::new();
    for dir in dirs
    {
        let Some(package) = now.manifests.get(dir)
        else
        {
            continue;
        };
        if !now.closure(dir).iter().any(|d| touched.contains(d))
        {
            continue;
        }
        let base = match then.dir_named(&package.name)
        {
            Some(dir) => then.harnesses(root, before, dir)?,
            None => Vec::new(),
        };
        let head = now.harnesses(root, head, dir)?;
        owed.extend(changed(&package.name, &base, &head));
    }
    Ok(owed)
}

// ── The report ────────────────────────────────────────────────────────────────

/// Whether `text` holds `word` as a whole word.
fn names(text: &str, word: &str) -> bool
{
    let part = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(word).any(|(at, _)| {
        let end = at.saturating_add(word.len());
        !text.get(..at).is_some_and(|t| t.ends_with(part))
            && !text.get(end..).is_some_and(|t| t.starts_with(part))
    })
}

/// The harnesses of `owed` that `section`, the lines of a body's Validation
/// section, does not name. One that shares its name with another owed harness
/// is named on a line that gives its source's module too, or its package when
/// the two share that as well.
pub fn unreported<'a>(owed: &'a [Owed], section: &[&str]) -> Vec<&'a Owed>
{
    let module = |o: &Owed| -> String {
        let mut segments = o.path.rsplit("::").skip(1).filter(|m| *m != "proofs");
        segments.next().unwrap_or(&o.package).to_owned()
    };
    owed.iter()
        .filter(|o| {
            let others: Vec<&Owed> = owed
                .iter()
                .filter(|p| p.name == o.name && !std::ptr::eq(*p, *o))
                .collect();
            let mut also = Vec::new();
            if !others.is_empty()
            {
                also.push(module(o));
            }
            if others.iter().any(|p| module(p) == module(o))
            {
                also.push(o.package.clone());
            }
            !section
                .iter()
                .any(|line| names(line, &o.name) && also.iter().all(|word| names(line, word)))
        })
        .collect()
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// `text` with the harness attribute for each `@proof`, which no line of
    /// this source may begin with: it would hold a harness then.
    fn proofs(text: &str) -> String
    {
        text.replace("@proof", "#[kani::proof]")
    }

    /// No harness.
    const NONE: [&str; 0] = [];

    /// A crate's sources: each path and its text.
    type Sources<'a> = [(&'a str, &'a str)];

    fn owned(sources: &Sources<'_>) -> Vec<(String, String)>
    {
        sources
            .iter()
            .map(|(p, t)| ((*p).to_owned(), proofs(t)))
            .collect()
    }

    /// The crate `wire` of the sources `own`, then each crate of `linked`'s,
    /// the first directory of a path its name. Each can name every one, and
    /// `tables`, a crate outside the tree.
    fn crates(own: &[(String, String)], linked: &[(String, String)]) -> Vec<Crate>
    {
        let mut by_name: Vec<(String, Vec<(String, String)>)> =
            vec![("wire".to_owned(), own.to_vec())];
        for source in linked
        {
            let name = source.0.split('/').next().unwrap();
            match by_name.iter_mut().find(|(n, _)| n == name)
            {
                Some((_, sources)) => sources.push(source.clone()),
                None => by_name.push((name.to_owned(), vec![source.clone()])),
            }
        }
        let externs: BTreeMap<String, usize> = by_name
            .iter()
            .enumerate()
            .map(|(at, (name, _))| (name.clone(), at))
            .collect();
        by_name
            .into_iter()
            .map(|(_, sources)| Crate {
                sources,
                externs: externs.clone(),
                outside: BTreeSet::from(["tables".to_owned()]),
            })
            .collect()
    }

    /// The names of the harnesses a change of a crate from `base` to `head`
    /// owes, which link `linked`'s sources before and after it.
    fn owes(base: &Sources<'_>, head: &Sources<'_>, linked: [&Sources<'_>; 2]) -> Vec<String>
    {
        let [then, now] = linked.map(owned);
        changed(
            "wire",
            &harnesses(&crates(&owned(base), &then)),
            &harnesses(&crates(&owned(head), &now)),
        )
        .into_iter()
        .map(|o| o.name)
        .collect()
    }

    /// A crate with a root, a parser and its property module, whose one
    /// harness reads the helper, the property and a bound.
    const ROOT: (&str, &str) = (
        "wire/src/lib.rs",
        "pub mod parse;\n#[cfg(any(test, kani, fuzzing))]\npub mod property;\n",
    );
    const PROPERTY: (&str, &str) = (
        "wire/src/property.rs",
        "pub fn holds(v: &[u8]) { assert!(crate::parse::read(v) <= 4); }\n\
         pub fn unread(v: u8) -> u8 { v }\n",
    );
    const PARSE: &str = "pub const LEN: usize = 4;\n\
         pub const OTHER: usize = 9;\n\
         pub fn read(v: &[u8]) -> usize { v.len().min(LEN) }\n\
         #[cfg(kani)]\n\
         mod proofs\n\
         {\n\
             use super::*;\n\
             fn any_bytes() -> [u8; LEN] { kani::any() }\n\
             fn idle() -> u8 { 0 }\n\
             /// Every buffer reads.\n\
             @proof\n\
             #[kani::unwind(5)]\n\
             fn every_buffer_reads() { crate::property::holds(&any_bytes()); }\n\
             @proof\n\
             fn every_byte_is_itself() { let b: u8 = kani::any(); assert_eq!(b, b); }\n\
         }\n";

    /// The owed names after `from` becomes `to` in the parser's source.
    fn parse_change(from: &str, to: &str) -> Vec<String>
    {
        let changed = PARSE.replace(from, to);
        assert_ne!(changed, PARSE, "{from}");
        owes(
            &[ROOT, PROPERTY, ("wire/src/parse.rs", PARSE)],
            &[ROOT, PROPERTY, ("wire/src/parse.rs", &changed)],
            [&[], &[]],
        )
    }

    // Defect caught: a change to a harness's body, unwind bound, bound
    // constant, `kani::any` helper or property owing no run of it, or owing
    // one of a harness beside it that it leaves alone.
    #[test]
    fn a_change_to_a_part_of_a_harness_owes_its_run()
    {
        let reads = ["every_buffer_reads"];
        assert_eq!(
            parse_change("holds(&any_bytes())", "holds(&any_bytes()[1..])"),
            reads
        );
        assert_eq!(parse_change("unwind(5)", "unwind(6)"), reads);
        assert_eq!(parse_change("LEN: usize = 4", "LEN: usize = 8"), reads);
        assert_eq!(
            parse_change("{ kani::any() }", "{ [kani::any(); LEN] }"),
            reads
        );
        let property = PROPERTY.1.replace("<= 4", "< 5");
        let source = ("wire/src/parse.rs", PARSE);
        assert_eq!(
            owes(
                &[ROOT, PROPERTY, source],
                &[ROOT, (PROPERTY.0, &property), source],
                [&[], &[]]
            ),
            reads
        );
    }

    // Defect caught: a run owed by a change to the code under proof, to a
    // comment, to the layout of a harness, or to proof code no harness reads.
    #[test]
    fn a_change_to_no_part_of_a_harness_owes_none()
    {
        assert_eq!(parse_change("v.len().min(LEN)", "v.len() % LEN"), NONE);
        assert_eq!(parse_change("OTHER: usize = 9", "OTHER: usize = 10"), NONE);
        assert_eq!(
            parse_change("/// Every buffer reads.", "// It reads."),
            NONE
        );
        assert_eq!(
            parse_change("fn idle() -> u8 { 0 }", "fn idle() -> u8 { 1 }"),
            NONE
        );
        assert_eq!(
            parse_change("(&any_bytes())", "(\n    &any_bytes(),\n)"),
            NONE
        );
    }

    // Defect caught: a new harness owing no run, or a harness moved with its
    // source or renamed crate directory owing one although nothing of it
    // changed.
    #[test]
    fn an_added_harness_is_owed_and_a_moved_one_is_not()
    {
        assert_eq!(
            parse_change(
                "@proof\nfn every_byte_is_itself()",
                "@proof\nfn every_bit() {}\n@proof\nfn every_byte_is_itself()"
            ),
            ["every_bit"]
        );
        let base = [ROOT, PROPERTY, ("wire/src/parse.rs", PARSE)];
        let moved = [
            ("lib/wire/src/lib.rs", ROOT.1),
            ("lib/wire/src/property.rs", PROPERTY.1),
            ("lib/wire/src/parse.rs", PARSE),
        ];
        assert_eq!(owes(&base, &moved, [&[], &[]]), NONE);
    }

    // Defect caught: a harness a macro declares left out, one entry's change
    // owing its neighbours, or a change to the macro owing none of them.
    #[test]
    fn a_macro_declares_a_harness_an_entry()
    {
        let source = "#[cfg(kani)]\nmod proofs\n{\n\
             macro_rules! steps {\n\
                 ($($proof:ident: $len:literal;)*) => {$(\n\
                     @proof\n\
                     fn $proof() { let _: [u8; $len] = kani::any(); }\n\
                 )*};\n\
             }\n\
             steps! { every_reg: 5; every_status: 9; }\n}\n";
        let owed = |from: &str, to: &str| {
            let head = source.replace(from, to);
            assert_ne!(head, source);
            owes(
                &[("wire/src/lib.rs", source)],
                &[("wire/src/lib.rs", &head)],
                [&[], &[]],
            )
        };
        assert_eq!(owed("every_reg: 5", "every_reg: 6"), ["every_reg"]);
        assert_eq!(owed("let _: ", "let _v: "), ["every_reg", "every_status"]);
        assert_eq!(
            owed("every_status: 9;", "every_status: 9; every_id: 4;"),
            ["every_id"]
        );
    }

    // Defect caught: a bound a harness reads from another crate missed, or a
    // name of the harness's own crate read as another crate's constant.
    #[test]
    fn a_bound_of_a_linked_crate_is_part_of_a_harness_that_reads_it()
    {
        let own = [(
            "wire/src/lib.rs",
            "enum State { Idle }\nimpl State { const IDLE: u8 = 7; }\nfn idle() {}\n#[cfg(kani)]\nmod proofs {\n\
             @proof\nfn every_word() { let _: [u8; abi::WORDS] = kani::any(); }\n\
             @proof\nfn every_state() { let _ = super::State::IDLE; }\n}\n",
        )];
        let link = |words: &str, idle: &str| {
            format!(
                "pub const WORDS: usize = {words};\n\
                 pub struct Cpu;\nimpl Cpu {{ pub const IDLE: u8 = {idle}; }}\n"
            )
        };
        let (then, words, idle) = (link("4", "0"), link("5", "0"), link("4", "1"));
        let path = "abi/src/lib.rs";
        assert_eq!(
            owes(&own, &own, [&[(path, &then)], &[(path, &words)]]),
            ["every_word"]
        );
        assert_eq!(owes(&own, &own, [&[(path, &then)], &[(path, &idle)]]), NONE);
    }

    // Defect caught: a constant another crate re-exports taken for one of the
    // same name and module in a third, or a constant that reads another crate's
    // of its own name taken for that one.
    #[test]
    fn a_constant_is_followed_into_the_crate_that_defines_it()
    {
        let own = [
            (
                "wire/src/lib.rs",
                "pub mod key;\npub const MAX: usize = boot::MAX;\n#[cfg(kani)]\nmod proofs {\n\
                 @proof\nfn every_key() { let _: [u8; crate::key::LEN] = kani::any(); }\n\
                 @proof\nfn every_count() { let _: [u8; super::MAX] = kani::any(); }\n}\n",
            ),
            (
                "wire/src/key.rs",
                "use crypto::ml;\npub const LEN: usize = 32 + ml::LEN;\n",
            ),
        ];
        let linked = |rows: &str, kit: &str, max: &str| {
            [
                ("crypto/src/lib.rs", "pub mod ml;\n".to_owned()),
                (
                    "crypto/src/ml/mod.rs",
                    "mod params;\npub use params::LEN;\n".to_owned(),
                ),
                (
                    "crypto/src/ml/params.rs",
                    format!("const ROWS: usize = {rows};\npub const LEN: usize = ROWS * 320;\n"),
                ),
                ("kit/src/ml.rs", format!("pub const LEN: usize = {kit};\n")),
                (
                    "boot/src/lib.rs",
                    format!("pub const MAX: usize = {max};\n"),
                ),
            ]
        };
        let owed = |now: [(&'static str, String); 5]| {
            let then = linked("6", "1952", "512");
            owes(
                &own,
                &own,
                [
                    &then.each_ref().map(|(p, t)| (*p, t.as_str())),
                    &now.each_ref().map(|(p, t)| (*p, t.as_str())),
                ],
            )
        };
        assert_eq!(owed(linked("5", "1952", "512")), ["every_key"]);
        assert_eq!(owed(linked("6", "1953", "512")), NONE);
        assert_eq!(owed(linked("6", "1952", "513")), ["every_count"]);
    }

    // Defect caught: a constant of another crate that a function imports in its
    // own body, or reads through a module it imports there or one its crate
    // re-exports, not found.
    #[test]
    fn a_constant_a_function_imports_in_its_body_is_part_of_its_harness()
    {
        let own = [(
            "wire/src/lib.rs",
            "pub use ipc::labels as passed;\n#[cfg(kani)]\nmod proofs {\n\
             const STAT: u64 = 9;\n\
             @proof\nfn every_open() { use ipc::labels as l; assert!(l::OPEN == kani::any()); }\n\
             @proof\nfn every_stat() { use ipc::labels::STAT; let _ = STAT; }\n\
             @proof\nfn every_read() { let _ = crate::passed::READ; }\n\
             @proof\nfn every_write() { use ipc::labels::*; let _ = WRITE; }\n}\n",
        )];
        let labels = |open: u8, stat: u8, read: u8, write: u8| {
            format!(
                "pub const OPEN: u64 = {open};\npub const STAT: u64 = {stat};\n\
                 pub const READ: u64 = {read};\npub const WRITE: u64 = {write};\n"
            )
        };
        let then = labels(1, 2, 3, 4);
        let path = "ipc/src/labels.rs";
        for (now, harness) in [
            (labels(0, 2, 3, 4), "every_open"),
            (labels(1, 0, 3, 4), "every_stat"),
            (labels(1, 2, 0, 4), "every_read"),
            (labels(1, 2, 3, 0), "every_write"),
        ]
        {
            assert_eq!(
                owes(&own, &own, [&[(path, &then)], &[(path, &now)]]),
                [harness]
            );
        }
    }

    /// Sources of `ipc::labels` and of the crate `abi`, `@1` for the value that
    /// changes: one the change leaves alone, one it changes, and one that
    /// re-exports the other crate.
    const LABELS: &str = "pub const LIMIT: u64 = 3;\npub const MAX: u64 = 4;\n";
    const CHANGED: &str = "pub const LIMIT: u64 = @1;\npub const MAX: u64 = 4;\n";
    const ALL: &str = "pub use abi::*;\n";

    /// The proof module of `items` and one harness, of the body `body`.
    fn proof(items: &str, body: &str) -> String
    {
        format!("#[cfg(kani)]\nmod proofs {{\n{items}\n@proof\nfn every_case() {{ {body} }}\n}}\n")
    }

    /// The harnesses owed when `@1` changes in the root `own` or in the sources
    /// of `ipc::labels` and `abi`.
    fn owed_of(own: &str, [ipc, abi]: [&str; 2]) -> Vec<String>
    {
        let at = |value: &str| [own, ipc, abi].map(|text| text.replace("@1", value));
        let ([own, ipc, abi], [own_now, ipc_now, abi_now]) = (at("1"), at("2"));
        let paths = ["ipc/src/labels.rs", "abi/src/lib.rs"];
        owes(
            &[("wire/src/lib.rs", &own)],
            &[("wire/src/lib.rs", &own_now)],
            [
                &[(paths[0], &ipc), (paths[1], &abi)],
                &[(paths[0], &ipc_now), (paths[1], &abi_now)],
            ],
        )
    }

    /// Those of `cases` whose change owes no run.
    fn hidden<'a>(cases: &[(&'a str, String, [&str; 2])]) -> Vec<&'a str>
    {
        cases
            .iter()
            .filter(|(_, own, linked)| owed_of(own, *linked) != ["every_case"])
            .map(|(case, ..)| *case)
            .collect()
    }

    // Defect caught: a name read both in the block that imports it and outside
    // it taken for the import alone.
    #[test]
    fn an_import_hides_no_other_meaning_outside_its_block()
    {
        let cases = [
            (
                "a type's constant beside an import of its name",
                proof(
                    "struct T;\nimpl T { const MAX: u64 = @1; fn holds(n: u64) -> bool \
                     { use ipc::labels::MAX; n < Self::MAX && n < MAX } }",
                    "let _ = T::holds(kani::any());",
                ),
                [LABELS, ""],
            ),
            (
                "a name read in and outside a block that imports it",
                proof(
                    "const LIMIT: u64 = @1;",
                    "{ use ipc::labels::LIMIT; let _ = LIMIT; } let _ = LIMIT;",
                ),
                [LABELS, ""],
            ),
            (
                "a name one method imports and another does not",
                proof(
                    "const LIMIT: u64 = @1;\nstruct T;\nimpl Bounded for T { \
                     fn low() -> u64 { use ipc::labels::LIMIT; LIMIT } \
                     fn high() -> u64 { LIMIT } }",
                    "let _: T = kani::any();",
                ),
                [LABELS, ""],
            ),
            (
                "a name outside the block that a `*` gives",
                proof(
                    "use abi::*;",
                    "{ use ipc::labels::LIMIT; let _ = LIMIT; } let _ = LIMIT;",
                ),
                [LABELS, CHANGED],
            ),
        ];
        assert_eq!(hidden(&cases), NONE);

        // An import of the block a name stands in is all it means there.
        let own = proof(
            "const LIMIT: u64 = @1;",
            "use ipc::labels::LIMIT; let _ = LIMIT;",
        );
        assert_eq!(owed_of(&own, [LABELS, ""]), NONE);
    }

    // Defect caught: a name whose import or path cannot be followed taken for
    // nothing, or for a namesake, and one an `as` renames sought by its new name.
    #[test]
    fn a_name_that_cannot_be_followed_is_every_item_it_can_mean()
    {
        let cases = [
            (
                "an import through a `*` of the module",
                proof(
                    "use ipc::*;",
                    "use labels::{LIMIT, MAX}; let _ = LIMIT + MAX;",
                ),
                [CHANGED, ""],
            ),
            (
                "an import through a renamed crate",
                proof(
                    "",
                    "use ipc as i; use i::labels::{LIMIT, MAX}; let _ = LIMIT + MAX;",
                ),
                [CHANGED, ""],
            ),
            (
                "a function a crate re-exports by `*`",
                proof("", "ipc::labels::helper(kani::any());"),
                [
                    ALL,
                    "const CAP: u64 = @1;\n#[cfg(kani)]\npub fn helper(n: u64) { assert!(n < CAP); }\n",
                ],
            ),
            (
                "a re-export by `*` beside a namesake in the crate",
                format!(
                    "mod other {{ pub const LIMIT: u64 = 7; }}\n{}",
                    proof("", "use ipc::labels::{LIMIT, MAX}; let _ = LIMIT + MAX;")
                ),
                [ALL, CHANGED],
            ),
            (
                "a renamed import of a re-export by `*`",
                format!(
                    "mod other {{ pub const LIMIT: u64 = 7; }}\n{}",
                    proof(
                        "",
                        "use ipc::labels::{LIMIT as CAP, MAX}; let _ = CAP + MAX;"
                    )
                ),
                [ALL, CHANGED],
            ),
            (
                "a renamed import from the module above",
                format!(
                    "const LIMIT: u64 = @1;\n{}",
                    proof("use super::LIMIT as CAP;", "let _ = CAP;")
                ),
                ["", ""],
            ),
        ];
        assert_eq!(hidden(&cases), NONE);
    }

    // Defect caught: a constant whose attribute or visibility holds a `::` not
    // read as a bound.
    #[test]
    fn a_constant_is_a_bound_whatever_stands_before_it()
    {
        let source = |head: &str, len: &str| {
            format!(
                "{head} const LEN: usize = {len};\n#[cfg(kani)]\nmod proofs {{\n\
                 @proof\nfn every_word() {{ let _: [u8; super::LEN] = kani::any(); }}\n}}\n"
            )
        };
        for head in [
            "pub",
            "#[expect(clippy::cast_possible_truncation, reason = \"a: b\")]\npub",
            "pub(in crate::wire)",
        ]
        {
            let (then, now) = (source(head, "4"), source(head, "5"));
            let path = "wire/src/lib.rs";
            assert_eq!(
                owes(&[(path, &then)], &[(path, &now)], [&[], &[]]),
                ["every_word"],
                "{head}"
            );
        }
    }

    // Defect caught: a name a module takes from another crate read as an item
    // of the same name elsewhere in the crate, or a name read through a
    // re-export, or a module imported under another name, not found.
    #[test]
    fn a_name_is_followed_through_the_imports_that_give_it()
    {
        let head = |export: &str, space: &str, check: &str| {
            [
                (
                    "wire/src/lib.rs",
                    "pub mod acpid;\n#[cfg(any(test, kani))]\npub mod property;\n".to_owned(),
                ),
                ("wire/src/acpid.rs", export.to_owned()),
                (
                    "wire/src/property/mod.rs",
                    "pub mod pci;\nmod acpid;\npub use acpid::holds;\n".to_owned(),
                ),
                (
                    "wire/src/property/pci.rs",
                    format!("pub struct Space({space});\n"),
                ),
                (
                    "wire/src/property/acpid.rs",
                    format!(
                        "use crate::acpid::Space;\npub fn holds() {{ let _: Space; {check} }}\n"
                    ),
                ),
                (
                    "wire/src/request.rs",
                    "use crate::acpid::{self, Space};\n#[cfg(kani)]\nmod proofs\n{\n\
                     use super::*;\nuse crate::property::{self as judged, pci};\n\
                     @proof\nfn every_space() { let _: Space = kani::any(); }\n\
                     @proof\nfn every_check() { judged::holds(); }\n\
                     @proof\nfn every_function() { let _ = pci::Space(0); }\n}\n"
                        .to_owned(),
                ),
            ]
        };
        let own = "pub enum Space { Io }\n";
        let owed = |now: [(&'static str, String); 6]| {
            let then = head(own, "u8", "");
            let of = |s: &[(&'static str, String)]| -> Vec<(String, String)> {
                s.iter()
                    .map(|(p, t)| ((*p).to_owned(), proofs(t)))
                    .collect()
            };
            changed(
                "wire",
                &harnesses(&crates(&of(&then), &[])),
                &harnesses(&crates(&of(&now), &[])),
            )
            .into_iter()
            .map(|o| o.name)
            .collect::<Vec<_>>()
        };
        assert_eq!(owed(head("pub use tables::fadt::Space;\n", "u8", "")), NONE);
        assert_eq!(owed(head(own, "u16", "")), ["every_function"]);
        assert_eq!(owed(head(own, "u8", "assert!(true);")), ["every_check"]);
    }

    /// A repository in a temporary directory, removed when dropped.
    struct Repo(std::path::PathBuf);

    impl Drop for Repo
    {
        fn drop(&mut self)
        {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl Repo
    {
        fn new(name: &str) -> Self
        {
            let dir = std::env::temp_dir()
                .join(format!("seraph-proof-runs-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let repo = Self(dir);
            repo.git(&["init", "-q", "-b", "master"]);
            repo
        }

        fn git(&self, args: &[&str]) -> String
        {
            let set = [
                "user.name=t",
                "user.email=t@example.com",
                "commit.gpgsign=false",
            ];
            let output = Command::new("git")
                .args(set.iter().flat_map(|s| ["-c", s]))
                .args(args)
                .current_dir(&self.0)
                .output()
                .unwrap();
            assert!(output.status.success(), "{args:?}: {output:?}");
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        }

        fn write(&self, path: &str, text: &str)
        {
            let path = self.0.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, proofs(text)).unwrap();
        }

        fn commit(&self) -> String
        {
            self.git(&["add", "-A"]);
            self.git(&["commit", "-q", "-m", "c"]);
            self.git(&["rev-parse", "HEAD"])
        }
    }

    // Defect caught: a change shaped like PR #2758's, which altered a
    // harness, the `kani::any` helper another reads, and added a harness in a
    // second crate, owing no run; or a commit's tree and the work tree read
    // apart.
    #[test]
    fn a_change_shaped_like_pr_2758_owes_its_harnesses()
    {
        let repo = Repo::new("shape");
        let decl = |any: &str, finish: &str| {
            format!(
                "#[cfg(kani)]\nmod proofs\n{{\n\
                 fn any_builder() -> u8 {{ {any} }}\n\
                 @proof\n#[kani::unwind(9)]\n\
                 fn every_field_is_absorbed_into_any_builder() {{ let _ = any_builder(); }}\n\
                 @proof\n\
                 fn every_builder_finishes_as_its_state_says() {{ {finish} }}\n\
                 @proof\nfn every_tag_is_known() {{}}\n}}\n"
            )
        };
        repo.write(
            "shared/driver-binding/Cargo.toml",
            "[package]\nname = \"driver-binding\"\n",
        );
        repo.write(
            "shared/ipc/Cargo.toml",
            "[package]\nname = \"ipc\"\n[dependencies]\n\
             driver-binding = { path = \"../driver-binding\" }\n",
        );
        repo.write(
            "shared/driver-binding/src/decl.rs",
            &decl("kani::any()", ""),
        );
        repo.write("shared/ipc/src/labels.rs", "pub fn label() {}\n");
        let base = repo.commit();
        repo.write(
            "shared/driver-binding/src/decl.rs",
            &decl("kani::any::<u8>() & 3", "assert!(true);"),
        );
        repo.write(
            "shared/ipc/src/labels.rs",
            "pub fn label() {}\n#[cfg(kani)]\nmod proofs\n{\n\
             @proof\nfn every_request_is_decided() {}\n}\n",
        );
        let work = owed(&repo.0, &base, Tree::Work).unwrap();
        let head = repo.commit();
        assert_eq!(owed(&repo.0, &base, Tree::Commit(&head)).unwrap(), work);
        let commands: Vec<String> = work.iter().map(Owed::command).collect();
        let run = |package: &str, path: &str| {
            format!("cargo xtask kani --component {package} --harness {path}")
        };
        assert_eq!(
            commands,
            [
                run(
                    "driver-binding",
                    "decl::proofs::every_field_is_absorbed_into_any_builder"
                ),
                run(
                    "driver-binding",
                    "decl::proofs::every_builder_finishes_as_its_state_says"
                ),
                run("ipc", "labels::proofs::every_request_is_decided"),
            ]
        );
        assert_eq!(owed(&repo.0, &head, Tree::Work).unwrap(), Vec::new());
    }

    // Defect caught: a crate the workspace's manifest places, one under
    // another name than its package's, or one behind another crate, not read,
    // so that a change to its constant owes no run.
    #[test]
    fn a_bound_is_read_from_each_crate_the_manifests_lead_to()
    {
        let repo = Repo::new("workspace");
        repo.write(
            "Cargo.toml",
            "[workspace.dependencies]\nboot-protocol = { path = \"abi/boot\" }\n\
             syscall = { path = \"abi/syscall\", package = \"syscall-abi\" }\n",
        );
        repo.write(
            "abi/boot/Cargo.toml",
            "[package]\nname = \"boot-protocol\"\n",
        );
        repo.write(
            "abi/syscall/Cargo.toml",
            "[package]\nname = \"syscall-abi\"\n[lib]\nname = \"syscall_abi\"\n\
             [dependencies.sizes]\npath = \"../sizes\"\n",
        );
        repo.write("abi/sizes/Cargo.toml", "[package]\nname = \"sizes\"\n");
        repo.write(
            "kernel/Cargo.toml",
            "[package]\nname = \"kernel\"\n[dependencies]\n\
             boot-protocol = { workspace = true }\nsyscall.workspace = true\n",
        );
        let boot = |cpus: &str| format!("pub const CPUS: usize = {cpus};\n");
        let sizes = |page: &str| format!("pub const PAGE: usize = {page};\n");
        repo.write("abi/boot/src/lib.rs", &boot("512"));
        repo.write("abi/syscall/src/lib.rs", "pub use sizes::PAGE;\n");
        repo.write("abi/sizes/src/lib.rs", &sizes("4096"));
        repo.write(
            "kernel/src/lib.rs",
            "#[cfg(kani)]\nmod proofs {\n\
             @proof\nfn every_cpu() { let _: [u8; boot_protocol::CPUS] = kani::any(); }\n\
             @proof\nfn every_page() { let _: [u8; syscall::PAGE] = kani::any(); }\n}\n",
        );
        let base = repo.commit();
        let names = |owed: Vec<Owed>| -> Vec<String> { owed.into_iter().map(|o| o.name).collect() };
        repo.write("abi/boot/src/lib.rs", &boot("513"));
        assert_eq!(
            names(owed(&repo.0, &base, Tree::Work).unwrap()),
            ["every_cpu"]
        );
        repo.write("abi/boot/src/lib.rs", &boot("512"));
        repo.write("abi/sizes/src/lib.rs", &sizes("8192"));
        assert_eq!(
            names(owed(&repo.0, &base, Tree::Work).unwrap()),
            ["every_page"]
        );
    }

    // Defect caught: a harness of the tree the reader does not see, so that a
    // change to it owes no run.
    #[test]
    fn every_harness_of_the_tree_is_read()
    {
        /// Git's empty tree, against which each harness is an added one.
        const EMPTY: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let owed = owed(root, EMPTY, Tree::Work).unwrap();
        let names: BTreeSet<&str> = owed.iter().map(|o| o.name.as_str()).collect();
        let mut declared = 0usize;
        for file in Tree::Work.harnessed(root).unwrap()
        {
            let text = std::fs::read_to_string(root.join(&file)).unwrap();
            let mut marked = false;
            for line in text.lines().map(str::trim_start)
            {
                marked |= line.starts_with("#[kani::proof");
                if marked && let Some(rest) = line.strip_prefix("fn ")
                {
                    marked = false;
                    let name = rest.split('(').next().unwrap();
                    if !name.starts_with('$')
                    {
                        declared += 1;
                        assert!(names.contains(name), "{file}: {name}");
                    }
                }
            }
        }
        assert!(declared > 0 && owed.len() > declared, "{declared} declared");
        assert!(names.contains("every_compatible_walk_step_records_its_ranges"));
    }

    // Defect caught: a harness the section does not name passed as reported:
    // by a longer name that holds its own, or by the report of another
    // module's harness of the same name.
    #[test]
    fn a_harness_is_reported_by_its_whole_name()
    {
        let proof = |package: &str, module: &str, name: &str| Owed {
            package: package.to_owned(),
            path: format!("{module}::proofs::{name}"),
            name: name.to_owned(),
            why: String::new(),
        };
        let missing = |owed: &[Owed], lines: &[&str]| -> Vec<String> {
            unreported(owed, lines)
                .iter()
                .map(|o| o.command())
                .collect()
        };
        let one = [proof("ipc", "reply", "every_reply")];
        assert_eq!(missing(&one, &["- `every_reply`: 12 s"]), NONE);
        assert_eq!(missing(&one, &["reply::proofs::every_reply 12 s"]), NONE);
        assert_eq!(missing(&one, &["- `every_reply_of_words`: 12 s"]).len(), 1);
        assert_eq!(missing(&one, &[]).len(), 1);
        let two = [
            proof("ipc", "reply", "round_trips"),
            proof("ipc", "log", "round_trips"),
            proof("elf", "log", "round_trips"),
        ];
        let lines = [
            "ipc log::proofs::round_trips 3 s",
            "elf log::proofs::round_trips 4 s",
        ];
        assert_eq!(missing(&two, &lines), [two[0].command()]);
        assert_eq!(missing(&two, &["round_trips"]).len(), 3);
    }
}
