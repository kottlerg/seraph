// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/app-manifest/src/agree.rs

//! The agreement of a manifest with its app's seal
//! (docs/application-model.md § The manifest, Agreement with the seal): the
//! same entries, and for each the same `exec`, `presents`, `hidden`,
//! `callers` and `interpreter`, and the same groups. The seal alone states
//! the identifier, the version, `library`, `runs-unsealed` and an
//! interpreted entry's interpreter, so none of them is compared.

use core::cmp::Ordering;

use objsig::app::{Seal, ident};

use crate::Manifest;

/// How a manifest disagrees with its seal: the first difference, the
/// groups' before the entries', the entries in name order, and an entry's
/// fields in the order above.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disagreement<'a>
{
    /// The groups differ.
    Groups,
    /// The seal names an entry the manifest does not state.
    MissingEntry(&'a [u8]),
    /// The manifest states an entry the seal does not name.
    ExtraEntry(&'a [u8]),
    /// The entry's `exec` differs.
    Exec(&'a [u8]),
    /// The entry's `presents` differs.
    Presents(&'a [u8]),
    /// The entry's `hidden` differs.
    Hidden(&'a [u8]),
    /// The entry's `callers` differs.
    Callers(&'a [u8]),
    /// The entry's `interpreter` differs.
    Interpreter(&'a [u8]),
}

/// Check that `manifest` agrees with `seal`, its app's parsed seal root.
/// One walk of the two groups and of the two entry lists, each ascending in
/// [`ident::key_cmp`].
///
/// # Errors
///
/// The first [`Disagreement`].
pub fn agree<'a>(manifest: &Manifest<'a>, seal: &Seal<'a>) -> Result<(), Disagreement<'a>>
{
    if !manifest.groups().iter().eq(seal.groups().iter())
    {
        return Err(Disagreement::Groups);
    }
    let mut stated = manifest.entries();
    let mut sealed = seal.entries().iter();
    let (mut left, mut right) = (stated.next(), sealed.next());
    loop
    {
        match (left, right)
        {
            (None, None) => return Ok(()),
            (Some(entry), None) => return Err(Disagreement::ExtraEntry(entry.name)),
            (None, Some(entry)) => return Err(Disagreement::MissingEntry(entry.name)),
            (Some(ours), Some(theirs)) => match ident::key_cmp(ours.name, theirs.name)
            {
                Ordering::Less => return Err(Disagreement::ExtraEntry(ours.name)),
                Ordering::Greater => return Err(Disagreement::MissingEntry(theirs.name)),
                Ordering::Equal =>
                {
                    let name = ours.name;
                    if ours.exec != theirs.exec
                    {
                        return Err(Disagreement::Exec(name));
                    }
                    if ours.presents != theirs.presents
                    {
                        return Err(Disagreement::Presents(name));
                    }
                    if ours.hidden != theirs.hidden
                    {
                        return Err(Disagreement::Hidden(name));
                    }
                    if ours.callers != theirs.callers
                    {
                        return Err(Disagreement::Callers(name));
                    }
                    if ours.interpreter != theirs.interpreter
                    {
                        return Err(Disagreement::Interpreter(name));
                    }
                    (left, right) = (stated.next(), sealed.next());
                }
            },
        }
    }
}
