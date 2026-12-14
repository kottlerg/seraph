// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/app-manifest/src/decode.rs

//! The decoder's step: one `key = value` line read against a small state
//! (the app's fields seen, the open entry and its fields seen, the last
//! entry's name, the count of entries). [`crate::Manifest::decode`] drives
//! it over svc-grammar's lines and closes it at the end.

use core::cmp::Ordering;

use objsig::app::ident;

use crate::field::{Field, forbidden_key};
use crate::forms::{self, Refusal};
use crate::{ENTRIES_MAX, Error, ErrorKind};

/// The entry a decoder has open: the line of its `entry` key and the
/// fields it has stated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Open
{
    /// The line of the `entry` key that opened it.
    pub(crate) line: usize,
    /// The fields stated, one bit each ([`Field::bit`]).
    pub(crate) seen: u32,
}

/// The state between two lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Decoder<'a>
{
    /// The app's fields stated, one bit each.
    pub(crate) app_seen: u32,
    /// The open entry, from its `entry` key to the next or the end.
    pub(crate) open: Option<Open>,
    /// The last entry's name.
    pub(crate) last: Option<&'a [u8]>,
    /// The entries opened.
    pub(crate) entries: usize,
    /// The value of `groups`.
    pub(crate) groups: Option<&'a [u8]>,
    /// The value of `provides-compat`.
    pub(crate) provides_compat: Option<&'a [u8]>,
}

/// The fields every entry states.
pub(crate) const REQUIRED: [Field; 2] = [Field::Exec, Field::Presents];

impl<'a> Decoder<'a>
{
    /// The state before the first line.
    pub(crate) const fn new() -> Self
    {
        Self {
            app_seen: 0,
            open: None,
            last: None,
            entries: 0,
            groups: None,
            provides_compat: None,
        }
    }

    /// Read the line `line`, `key = value`.
    ///
    /// # Errors
    ///
    /// The first rule the line breaks, in this order: `Forbidden` for a
    /// forbidden key, else `UnknownKey` for any key not a field's; for
    /// `entry`, the open entry's `Missing` (at its own line), then the
    /// name's `Value`, `Order` against the last entry's name, and
    /// `TooMany` past [`ENTRIES_MAX`]; for any other field `Placement` (an
    /// app's field after the first entry, an entry's before it), then
    /// `DuplicateKey`, then the value's refusal ([`forms::check`]).
    pub(crate) fn step(&mut self, line: usize, key: &'a [u8], value: &'a [u8])
    -> Result<(), Error>
    {
        let at = |kind| Error { line, kind };
        let Some(field) = Field::from_key(key)
        else
        {
            return Err(at(
                forbidden_key(key).map_or(ErrorKind::UnknownKey, ErrorKind::Forbidden)
            ));
        };
        let refused = |refusal| at(refusal_kind(field, refusal));
        if field == Field::Entry
        {
            self.close()?;
            forms::check(field, value).map_err(refused)?;
            if self
                .last
                .is_some_and(|last| ident::key_cmp(last, value) != Ordering::Less)
            {
                return Err(at(ErrorKind::Order(field)));
            }
            if self.entries >= ENTRIES_MAX
            {
                return Err(at(ErrorKind::TooMany(field)));
            }
            self.entries = self.entries.saturating_add(1);
            self.last = Some(value);
            self.open = Some(Open { line, seen: 0 });
            return Ok(());
        }
        let seen = if field.is_app()
        {
            if self.last.is_some()
            {
                return Err(at(ErrorKind::Placement(field)));
            }
            &mut self.app_seen
        }
        else
        {
            let Some(open) = self.open.as_mut()
            else
            {
                return Err(at(ErrorKind::Placement(field)));
            };
            &mut open.seen
        };
        if *seen & field.bit() != 0
        {
            return Err(at(ErrorKind::DuplicateKey(field)));
        }
        forms::check(field, value).map_err(refused)?;
        *seen |= field.bit();
        match field
        {
            Field::Groups => self.groups = Some(value),
            Field::ProvidesCompat => self.provides_compat = Some(value),
            Field::Entry
            | Field::Exec
            | Field::Presents
            | Field::Callers
            | Field::Hidden
            | Field::Interpreter
            | Field::Storage
            | Field::Settings
            | Field::Asks
            | Field::Views
            | Field::Compat =>
            {}
        }
        Ok(())
    }

    /// Close the open entry, if any.
    ///
    /// # Errors
    ///
    /// `Missing` at the entry's line for the first of [`REQUIRED`] it does
    /// not state.
    pub(crate) fn close(&mut self) -> Result<(), Error>
    {
        let Some(open) = self.open.take()
        else
        {
            return Ok(());
        };
        match REQUIRED.iter().find(|field| open.seen & field.bit() == 0)
        {
            Some(&field) => Err(Error {
                line: open.line,
                kind: ErrorKind::Missing(field),
            }),
            None => Ok(()),
        }
    }
}

/// The error kind of `refusal` of a value of `field`.
pub(crate) const fn refusal_kind(field: Field, refusal: Refusal) -> ErrorKind
{
    match refusal
    {
        Refusal::Forbidden(forbidden) => ErrorKind::Forbidden(forbidden),
        Refusal::Form => ErrorKind::Value(field),
        Refusal::Order => ErrorKind::Order(field),
        Refusal::TooMany => ErrorKind::TooMany(field),
    }
}
