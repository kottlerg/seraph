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
//! The sources are read without the compiler: a name is resolved by the
//! module it is called through, then the reader's own module, then the module
//! its file imports it from, then its file, then the modules its file names.
//! A name none of those settles takes every item so named, so a doubt owes a
//! run and hides none.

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

/// The path segments that name no module of their own.
const RELATIVE: [&str; 4] = ["self", "super", "crate", "Self"];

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
    /// The path segment before it, when it has one that names a module or a
    /// type.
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

/// A source of a crate, as its items' names are resolved in it.
#[derive(Clone, Debug)]
struct Source
{
    path: String,
    /// Whether it is a source of a crate the harnesses' own links.
    linked: bool,
    imports: Imports,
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
        let through = (before(1) == colon && before(2) == colon)
            .then(|| match before(3)
            {
                Some(Token::Word(segment)) if !RELATIVE.contains(&segment) =>
                {
                    Some(segment.to_owned())
                }
                _ => None,
            })
            .flatten();
        let path = before(1) == colon && before(2) == colon;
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
            Head::Use => imported(whole, &mut self.imports),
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
        reads.retain(|r| r.name != name || r.through.is_some());
        self.items.push(Item {
            kind,
            name: name.to_owned(),
            source: scope.source,
            module: scope.module.clone(),
            member: inside == Inside::Type,
            text: line(whole),
            reads,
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
                            through: None,
                            method: false,
                        }])
                        .collect(),
                    text,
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

/// Add to `imports` what the `use` item `whole` brings in. A path that ends in
/// `*` names nothing, and one through `self` or `super` leaves its name to the
/// source it is read in.
fn imported(whole: &[Token<'_>], imports: &mut Imports)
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
        if let [.., parent, name] = path.as_slice()
            && !matches!(*parent, "self" | "super")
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
    let typed = whole.iter().position(|t| *t == Token::Mark(b':'));
    typed.is_some_and(|colon| {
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

/// The harnesses of a crate whose own sources are `own`, each a path and its
/// text, with the integer constants of `linked`, the sources of the crates it
/// depends on.
fn harnesses(own: &[(String, String)], linked: &[(String, String)]) -> Vec<Harness>
{
    let mut proof = vec![false; own.len()];
    // A source is proof code when the module that names it is; one round for
    // each level of modules, until no source is newly so.
    let (mut reader, mut sources);
    loop
    {
        reader = Reader::default();
        sources = Vec::new();
        let mut found = proof.clone();
        for (index, (path, text)) in own.iter().enumerate()
        {
            let read = tokens(text);
            let scope = Scope {
                source: index,
                module: module_of(path).map(str::to_owned).into_iter().collect(),
                proof: proof.get(index).copied().unwrap_or(false),
            };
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
                linked: false,
                imports: std::mem::take(&mut reader.imports),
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
            break;
        }
        proof = found;
    }
    reader.expand();
    let mut others = Reader::default();
    for (path, text) in linked
    {
        let scope = Scope {
            source: sources.len(),
            module: module_of(path).map(str::to_owned).into_iter().collect(),
            proof: false,
        };
        others.read(&tokens(text), &scope, Inside::Module);
        sources.push(Source {
            path: path.clone(),
            linked: true,
            imports: Imports::new(),
            words: BTreeSet::new(),
        });
    }
    others.items.retain(|item| item.kind == Kind::Bound);
    reader.items.append(&mut others.items);
    assemble(&reader.items, &sources)
}

/// Each harness of `items` with the parts it reaches.
fn assemble(items: &[Item], sources: &[Source]) -> Vec<Harness>
{
    let mut named: BTreeMap<&str, Vec<&Item>> = BTreeMap::new();
    for item in items.iter().filter(|i| i.kind != Kind::Harness)
    {
        named.entry(&item.name).or_default().push(item);
    }
    let label = |item: &Item| {
        let path = sources.get(item.source).map_or("", |s| s.path.as_str());
        format!("`{}` of {path}", item.name)
    };
    items
        .iter()
        .filter(|item| item.kind == Kind::Harness)
        .map(|harness| {
            let mut reached: Vec<&Item> = vec![harness];
            let mut next = 0usize;
            while let Some(item) = reached.get(next).copied()
            {
                next = next.saturating_add(1);
                for read in &item.reads
                {
                    for part in resolve(item, read, &named, sources)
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

/// The items by name.
type Named<'a> = BTreeMap<&'a str, Vec<&'a Item>>;

/// How many re-exports a name is followed through.
const REEXPORTS: usize = 4;

/// The items named `name` in the module `module`, or, when it holds none, in
/// each one a source of that module imports the name from.
fn exported<'a>(
    module: &str,
    name: &str,
    named: &Named<'a>,
    sources: &[Source],
    depth: usize,
) -> Vec<&'a Item>
{
    let found: Vec<&Item> = named
        .get(name)
        .into_iter()
        .flatten()
        .filter(|i| i.module.last().map_or("crate", String::as_str) == module)
        .copied()
        .collect();
    let Some(depth) = depth.checked_sub(1)
    else
    {
        return found;
    };
    if !found.is_empty()
    {
        return found;
    }
    sources
        .iter()
        .filter(|s| !s.linked && module_of(&s.path).unwrap_or("crate") == module)
        .filter_map(|s| s.imports.get(name))
        .flatten()
        .flat_map(|i| exported(&i.parent, &i.name, named, sources, depth))
        .collect()
}

/// The items that `reader` can mean by `read`: those of the module or type it
/// is read through, else of the reader's module, else of the module its source
/// imports the name from, else of its source, else of a module its source
/// names, else all of the name. A name imported from another crate is that
/// crate's constant or none. A constant of a type is read only through the
/// type, or in its source, and a constant read through a type is none of a
/// module's.
fn resolve<'a>(reader: &Item, read: &Read, named: &Named<'a>, sources: &[Source]) -> Vec<&'a Item>
{
    let source = sources.get(reader.source);
    let imports = |name: &str| {
        source
            .and_then(|s| s.imports.get(name))
            .map_or(&[][..], Vec::as_slice)
    };
    let fits = |i: &Item| {
        let typed = read
            .through
            .as_ref()
            .is_some_and(|t| t.starts_with(|c: char| c.is_ascii_uppercase()));
        match i.kind
        {
            Kind::Method => read.method || read.through.is_some(),
            Kind::Bound =>
            {
                !read.method
                    && (i.module.last() == read.through.as_ref()
                        || (!typed && (!i.member || i.source == reader.source)))
            }
            Kind::Harness | Kind::Proof | Kind::Other => !read.method,
        }
    };
    let given = |module: &str, name: &str| -> Vec<&'a Item> {
        let mut found = exported(module, name, named, sources, REEXPORTS);
        found.retain(|i| fits(i));
        found
    };
    if let Some(through) = &read.through
    {
        // A module imported under another name is read through its own.
        let module = imports(through).first().map_or(through, |i| &i.name);
        let found = given(module, &read.name);
        if !found.is_empty()
        {
            return found;
        }
    }
    let candidates: Vec<&Item> = named
        .get(read.name.as_str())
        .into_iter()
        .flatten()
        .filter(|i| fits(i))
        .copied()
        .collect();
    let kept = |tier: &dyn Fn(&Item) -> bool| -> Vec<&'a Item> {
        candidates.iter().filter(|i| tier(i)).copied().collect()
    };
    let here = kept(&|i| i.source == reader.source && i.module == reader.module);
    if !here.is_empty()
    {
        return here;
    }
    let from = imports(&read.name);
    if read.through.is_none() && !read.method && !from.is_empty()
    {
        let found: Vec<&Item> = from
            .iter()
            .flat_map(|i| given(&i.parent, &i.name))
            .collect();
        if !found.is_empty()
        {
            return found;
        }
        let own = |root: &str| {
            root == "crate"
                || sources
                    .iter()
                    .any(|s| !s.linked && module_of(&s.path) == Some(root))
        };
        if from.iter().all(|i| foreign(i, sources, &own))
        {
            return kept(&|i| sources.get(i.source).is_some_and(|s| s.linked));
        }
    }
    let same = kept(&|i| i.source == reader.source);
    if !same.is_empty()
    {
        return same;
    }
    let near = kept(&|i| {
        i.module
            .last()
            .is_some_and(|m| source.is_some_and(|s| s.words.contains(m)))
    });
    if near.is_empty() { candidates } else { near }
}

/// Whether `import` leads out of the crate: from another crate, or from a
/// module that itself imports the name from one. A second module of the same
/// name that imports the name from the first says nothing of where it comes
/// from. `own` tells the first segment of a path in the crate.
fn foreign(import: &Import, sources: &[Source], own: &dyn Fn(&str) -> bool) -> bool
{
    if !own(&import.root)
    {
        return true;
    }
    let mut passed = sources
        .iter()
        .filter(|s| !s.linked && module_of(&s.path).unwrap_or("crate") == import.parent)
        .filter_map(|s| s.imports.get(&import.name))
        .flatten()
        .filter(|i| i.parent != import.parent || i.name != import.name)
        .peekable();
    passed.peek().is_some() && passed.all(|i| !own(&i.root))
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
    /// The directories of the packages it depends on by path.
    deps: Vec<String>,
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
        let mut manifests = BTreeMap::new();
        for (path, text) in tree.texts(root, &paths)?
        {
            let dir = path.strip_suffix("/Cargo.toml").unwrap_or(&path).to_owned();
            if let Some(manifest) = manifest(&path, &text)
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

    /// The harnesses of the package in `dir`.
    fn harnesses(&self, root: &Path, tree: Tree<'_>, dir: &str) -> Result<Vec<Harness>>
    {
        let deps = self.manifests.get(dir).map_or(&[][..], |m| &m.deps);
        let linked: Vec<&String> = deps.iter().flat_map(|d| self.sources(d)).collect();
        Ok(harnesses(
            &tree.texts(root, &self.sources(dir))?,
            &tree.texts(root, &linked)?,
        ))
    }
}

/// The package name and the path dependencies of the manifest `text` at
/// `path`; `None` for one that names no package.
fn manifest(path: &str, text: &str) -> Option<Manifest>
{
    let mut name = None;
    let mut deps = Vec::new();
    let mut table = "";
    for line in text.lines().map(str::trim)
    {
        if line.starts_with('[')
        {
            table = line;
        }
        else if table == "[package]" && name.is_none()
        {
            name = line
                .strip_prefix("name")
                .map(str::trim_start)
                .and_then(|rest| rest.strip_prefix('='))
                .map(|value| value.trim().trim_matches('"').to_owned());
        }
        if table.contains("dependencies")
            && !line.starts_with('#')
            && let Some((before, rest)) = line.split_once("path")
            && before
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric())
            && let Some(literal) = rest.split('"').nth(1)
            && let Some(dir) = crate::embeds::resolve(path, literal)
        {
            deps.push(dir);
        }
    }
    name.map(|name| Manifest { name, deps })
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
        if !touched.contains(dir) && !package.deps.iter().any(|d| touched.contains(d.as_str()))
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

    /// The names of the harnesses a change of a crate from `base` to `head`
    /// owes, which link `linked`'s sources before and after it.
    fn owes(base: &Sources<'_>, head: &Sources<'_>, linked: [&Sources<'_>; 2]) -> Vec<String>
    {
        let [then, now] = linked.map(owned);
        changed(
            "wire",
            &harnesses(&owned(base), &then),
            &harnesses(&owned(head), &now),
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
            "enum State { Idle }\nfn idle() {}\n#[cfg(kani)]\nmod proofs {\n\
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
                &harnesses(&of(&then), &[]),
                &harnesses(&of(&now), &[]),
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
