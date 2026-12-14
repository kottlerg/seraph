// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/app-manifest/src/forms.rs

//! The forms of the manifest's values: one token, or a list of tokens
//! separated by spaces or tabs, each in its field's form, a list strictly
//! ascending ([`ident::key_cmp`]) so that no token repeats.
//!
//! Before its form, every token is screened for what a manifest never
//! carries ([`Forbidden`]): a token that begins with `/`, or that holds
//! one in a field whose grammar holds no `/` ([`Field::holds_slash`]), is
//! a path in someone's storage; an ask that ends in `:grant` is a grant,
//! and one under `devmgr.` a device's capability.

use core::cmp::Ordering;

use objsig::app::{Callers, Presents, ident};

use crate::field::{Field, Forbidden};

/// The longest named capability an ask names, in bytes: the longest name
/// svcmgr's registry holds (`ipc::svcmgr_labels::NAME_MAX`).
pub const CAPABILITY_MAX: usize = 64;

/// The most groups an app states: the seal's group count is one byte.
pub const GROUPS_MAX: usize = 255;

/// The suffix of an ask that would carry a grant.
const GRANT_SUFFIX: &[u8] = b":grant";

/// The prefix of devmgr's capabilities, through which devices reach a
/// process.
const DEVICE_PREFIX: &[u8] = b"devmgr.";

/// The prefix of a volume ask.
const VOLUME_PREFIX: &[u8] = b"volume:";

/// The prefix of a space ask.
const SPACE_PREFIX: &[u8] = b"space:";

/// The roots a `provides-compat` path lies under: `/usr/share/<x>` and
/// `/etc/<x>` (docs/filesystem-layout.md § Compatibility mapping).
const COMPAT_ROOTS: [&[u8]; 2] = [b"share/", b"etc/"];

/// An ask: what an entry asks for beyond its base environment
/// (docs/application-model.md § Asks and declarations).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask<'a>
{
    /// `designated`: the designated items, at their own paths.
    Designated,
    /// `files`: `/files`.
    Files,
    /// `namespace`: the leader's view, read-write, less what the document
    /// excludes.
    Namespace,
    /// `namespace:read`: the same, read-only.
    NamespaceRead,
    /// `home`: `/settings/common` and the dotted half of the split `/home`.
    Home,
    /// `commands`: `/commands`.
    Commands,
    /// `temp`: `/temp`.
    Temp,
    /// `runtime`: `/runtime`.
    Runtime,
    /// `pty`: a pseudo-terminal pair.
    Pty,
    /// `volume:<name>`: `/volumes/<name>`; the name is of the entry name's
    /// form.
    Volume(&'a [u8]),
    /// `space:<name>`: `/spaces/<name>`; the name is of the entry name's
    /// form.
    Space(&'a [u8]),
    /// `<service>.<name>`: a named capability ([`is_capability`]).
    Capability(&'a [u8]),
}

/// The asks named by one word, with their words.
pub const NAMED_ASKS: [(&str, Ask<'static>); 9] = [
    ("designated", Ask::Designated),
    ("files", Ask::Files),
    ("namespace", Ask::Namespace),
    ("namespace:read", Ask::NamespaceRead),
    ("home", Ask::Home),
    ("commands", Ask::Commands),
    ("temp", Ask::Temp),
    ("runtime", Ask::Runtime),
    ("pty", Ask::Pty),
];

/// A compatibility name an entry expects
/// (docs/filesystem-layout.md § Compatibility mapping).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compat
{
    /// `tmp`: `/tmp`, the same node as `/temp`, for an entry that holds
    /// `/temp`.
    Tmp,
}

/// Why a value is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal
{
    /// A token carries what a manifest never carries.
    Forbidden(Forbidden),
    /// The value is out of its field's form.
    Form,
    /// A list's token does not follow the one before it.
    Order,
    /// A list holds more tokens than its bound.
    TooMany,
}

/// Whether `byte` separates a list's tokens: a space or a tab.
const fn is_separator(byte: u8) -> bool
{
    byte == b' ' || byte == b'\t'
}

/// A value of a list field: its tokens, separated by spaces or tabs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tokens<'a>
{
    value: &'a [u8],
}

impl<'a> Tokens<'a>
{
    /// The tokens of `value`.
    pub(crate) const fn new(value: &'a [u8]) -> Self
    {
        Self { value }
    }

    /// The tokens, in order.
    #[must_use]
    pub const fn iter(&self) -> TokenIter<'a>
    {
        TokenIter { rest: self.value }
    }
}

impl<'a> IntoIterator for &Tokens<'a>
{
    type Item = &'a [u8];
    type IntoIter = TokenIter<'a>;

    fn into_iter(self) -> TokenIter<'a>
    {
        self.iter()
    }
}

impl<'a> IntoIterator for Tokens<'a>
{
    type Item = &'a [u8];
    type IntoIter = TokenIter<'a>;

    fn into_iter(self) -> TokenIter<'a>
    {
        self.iter()
    }
}

/// The tokens of a [`Tokens`], in order.
#[derive(Clone, Debug)]
pub struct TokenIter<'a>
{
    rest: &'a [u8],
}

#[cfg(kani)]
impl<'a> TokenIter<'a>
{
    /// The bytes the walk has not read yet.
    pub(crate) const fn rest(&self) -> &'a [u8]
    {
        self.rest
    }
}

impl<'a> Iterator for TokenIter<'a>
{
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]>
    {
        let start = self.rest.iter().position(|&byte| !is_separator(byte))?;
        let rest = self.rest.get(start..).unwrap_or_default();
        let len = rest
            .iter()
            .position(|&byte| is_separator(byte))
            .unwrap_or(rest.len());
        let (token, after) = rest.split_at_checked(len).unwrap_or((rest, &[]));
        self.rest = after;
        Some(token)
    }
}

/// The ask `token` names: the reader of one token of `asks`, which the
/// decoder applies to each, and which any other reader of an ask in the
/// manifest's vocabulary shares.
///
/// # Errors
///
/// In this order: [`Refusal::Forbidden`] with `StoragePath` for a token
/// that holds a `/`, with `Grant` for one that ends in `:grant`, and with
/// `DeviceClass` for one under `devmgr.`; then [`Refusal::Form`] for a
/// token that is no ask.
pub fn ask(token: &[u8]) -> Result<Ask<'_>, Refusal>
{
    screen(Field::Asks, token)?;
    if token.ends_with(GRANT_SUFFIX)
    {
        return Err(Refusal::Forbidden(Forbidden::Grant));
    }
    if token.starts_with(DEVICE_PREFIX)
    {
        return Err(Refusal::Forbidden(Forbidden::DeviceClass));
    }
    if let Some(&(_, named)) = NAMED_ASKS.iter().find(|(word, _)| word.as_bytes() == token)
    {
        return Ok(named);
    }
    if let Some(name) = token.strip_prefix(VOLUME_PREFIX)
    {
        return if ident::is_entry_name(name)
        {
            Ok(Ask::Volume(name))
        }
        else
        {
            Err(Refusal::Form)
        };
    }
    if let Some(name) = token.strip_prefix(SPACE_PREFIX)
    {
        return if ident::is_entry_name(name)
        {
            Ok(Ask::Space(name))
        }
        else
        {
            Err(Refusal::Form)
        };
    }
    if is_capability(token)
    {
        Ok(Ask::Capability(token))
    }
    else
    {
        Err(Refusal::Form)
    }
}

/// Whether `name` is a named capability's: 1 to [`CAPABILITY_MAX`] bytes of
/// two or more components separated by single `.`, each one or more of
/// `a` to `z`, `0` to `9`, `_` and `-`, as svcmgr's registry names its
/// services' capabilities (`logd.query`, `pwrmgr.deny`).
#[must_use]
pub fn is_capability(name: &[u8]) -> bool
{
    let component = |part: &[u8]| {
        !part.is_empty()
            && part.iter().all(|&byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
            })
    };
    name.len() <= CAPABILITY_MAX
        && name.contains(&b'.')
        && name.split(|&byte| byte == b'.').all(component)
}

/// The compatibility name `token` is.
#[must_use]
pub fn compat(token: &[u8]) -> Option<Compat>
{
    (token == b"tmp").then_some(Compat::Tmp)
}

/// Whether `token` is a path an app provides for compatibility:
/// `share/<c>` or `etc/<c>`, `<c>` one component of a relative path's form
/// ([`ident::is_path`]).
#[must_use]
pub fn is_provided_compat(token: &[u8]) -> bool
{
    COMPAT_ROOTS.iter().any(|root| {
        token
            .strip_prefix(*root)
            .is_some_and(|name| !name.contains(&b'/') && ident::is_path(name))
    })
}

/// The value of `presents`.
#[must_use]
pub fn presents(token: &[u8]) -> Option<Presents>
{
    match token
    {
        b"terminal" => Some(Presents::Terminal),
        b"display" => Some(Presents::Display),
        b"none" => Some(Presents::None),
        _ => None,
    }
}

/// The value of `callers`.
#[must_use]
pub fn callers(token: &[u8]) -> Option<Callers>
{
    match token
    {
        b"leader" => Some(Callers::Leader),
        b"any" => Some(Callers::Any),
        _ => None,
    }
}

/// The value of a flag: `yes` or `no`.
#[must_use]
pub fn flag(token: &[u8]) -> Option<bool>
{
    match token
    {
        b"yes" => Some(true),
        b"no" => Some(false),
        _ => None,
    }
}

/// What `token` carries that a manifest never carries, as a token of
/// `field`: a path in someone's storage.
fn screen(field: Field, token: &[u8]) -> Result<(), Refusal>
{
    let path = token.first() == Some(&b'/') || (!field.holds_slash() && token.contains(&b'/'));
    if path
    {
        Err(Refusal::Forbidden(Forbidden::StoragePath))
    }
    else
    {
        Ok(())
    }
}

/// Whether `token` is in the form of one token of `field`, screened.
pub(crate) fn in_form(field: Field, token: &[u8]) -> Result<(), Refusal>
{
    screen(field, token)?;
    let formed = match field
    {
        Field::Entry => ident::is_entry_name(token),
        Field::Exec => ident::is_path(token),
        Field::Presents => presents(token).is_some(),
        Field::Callers => callers(token).is_some(),
        Field::Hidden | Field::Interpreter | Field::Storage | Field::Settings =>
        {
            flag(token).is_some()
        }
        Field::Groups | Field::Views => ident::is_identifier(token),
        Field::ProvidesCompat => is_provided_compat(token),
        Field::Asks => return ask(token).map(|_| ()),
        Field::Compat => compat(token).is_some(),
    };
    if formed { Ok(()) } else { Err(Refusal::Form) }
}

/// One step of the walk of a list of `field`: `token`, after `previous` and
/// `count` tokens in all. The count with `token`, or its refusal: its
/// screen, then its form, then its order, then the bound on the groups.
pub(crate) fn walk_step(
    field: Field,
    previous: Option<&[u8]>,
    count: usize,
    token: &[u8],
) -> Result<usize, Refusal>
{
    in_form(field, token)?;
    if previous.is_some_and(|before| ident::key_cmp(before, token) != Ordering::Less)
    {
        return Err(Refusal::Order);
    }
    let count = count.saturating_add(1);
    if field == Field::Groups && count > GROUPS_MAX
    {
        return Err(Refusal::TooMany);
    }
    Ok(count)
}

/// Check `value` as the value of `field`: one token in its form, or a list
/// of one or more tokens, each in its form, strictly ascending, and at most
/// [`GROUPS_MAX`] groups.
///
/// # Errors
///
/// The [`Refusal`] of the first token that breaks a rule, in order; for a
/// token, its screen, then its form, then its order.
pub fn check(field: Field, value: &[u8]) -> Result<(), Refusal>
{
    if !field.is_list()
    {
        return in_form(field, value);
    }
    let mut previous: Option<&[u8]> = None;
    let mut count = 0usize;
    for token in Tokens::new(value)
    {
        count = walk_step(field, previous, count, token)?;
        previous = Some(token);
    }
    if previous.is_none()
    {
        Err(Refusal::Form)
    }
    else
    {
        Ok(())
    }
}
