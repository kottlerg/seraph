// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/spaces/mod.rs

//! The session's spaces (services/viewd/docs/view.md § Spaces): the
//! [`Table`] of the roots sessiond hands the view service in `SPACES`
//! before `INIT`, each a space's owner root under the space's name, which
//! the view places at `/spaces/<name>`. The table is sealed at `INIT`: a
//! session's spaces are fixed for its life. Nothing here makes a syscall.

use alloc::vec::Vec;

use objsig::app::ident::is_entry_name;

/// The spaces a session's view holds at most (`viewd_labels::SPACES_MAX`).
pub const SPACES_MAX: usize = sessiond_config::spaces::SPACES_MAX;

/// Why a window of spaces was not added to the [`Table`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused
{
    /// A name is not an entry name (`objsig::app::ident::is_entry_name`),
    /// or the window or the table holds it already.
    Invalid,
    /// The table would hold more than [`SPACES_MAX`].
    Limit,
    /// The table's memory could not be had.
    Memory,
}

/// The session's spaces, each root under its space's name, in the order they
/// were added, a space's index its place in that order; at most
/// [`SPACES_MAX`], no two of one name.
#[derive(Debug, Default)]
pub struct Table
{
    entries: Vec<(Vec<u8>, u64)>,
}

impl Table
{
    /// A table that holds nothing: a session granted no space.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            entries: Vec::new(),
        }
    }

    /// Add `window`, each name with the root of its space, all or none.
    ///
    /// # Errors
    ///
    /// [`Refused::Invalid`] for a name that is not an entry name, or one an
    /// earlier entry of `window` or the table holds; [`Refused::Limit`]
    /// when the table would then hold more than [`SPACES_MAX`];
    /// [`Refused::Memory`] when its memory cannot be had. The table is
    /// unchanged on every refusal.
    pub fn add(&mut self, window: &[(&[u8], u64)]) -> Result<(), Refused>
    {
        for (index, &(name, _)) in window.iter().enumerate()
        {
            let earlier = window.get(..index).unwrap_or_default();
            if !is_entry_name(name)
                || earlier.iter().any(|&(other, _)| other == name)
                || self.index(name).is_some()
            {
                return Err(Refused::Invalid);
            }
        }
        if self.entries.len().saturating_add(window.len()) > SPACES_MAX
        {
            return Err(Refused::Limit);
        }
        let mut names = Vec::new();
        names
            .try_reserve_exact(window.len())
            .map_err(|_| Refused::Memory)?;
        for &(name, _) in window
        {
            let mut owned = Vec::new();
            owned
                .try_reserve_exact(name.len())
                .map_err(|_| Refused::Memory)?;
            owned.extend_from_slice(name);
            names.push(owned);
        }
        self.entries
            .try_reserve(window.len())
            .map_err(|_| Refused::Memory)?;
        self.entries
            .extend(names.into_iter().zip(window.iter().map(|&(_, root)| root)));
        Ok(())
    }

    /// The index of the space `name`, when the table holds it.
    #[must_use]
    pub fn index(&self, name: &[u8]) -> Option<usize>
    {
        self.entries
            .iter()
            .position(|(held, _)| held.as_slice() == name)
    }

    /// The name and the root of the space at `index`.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<(&[u8], u64)>
    {
        self.entries
            .get(index)
            .map(|(name, root)| (name.as_slice(), *root))
    }

    /// The count of spaces the table holds.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.entries.len()
    }

    /// Whether the table holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests;
