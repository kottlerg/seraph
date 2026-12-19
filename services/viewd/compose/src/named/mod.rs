// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/named/mod.rs

//! The session's named capabilities (services/viewd/docs/launch.md § Named
//! capabilities): the [`Table`] sessiond hands the view service in
//! `NAMED_CAPS` before `INIT`, and which of them a launch grants its child
//! ([`granted`]).
//!
//! A named capability is no part of the namespace, so neither the job's
//! ceiling nor the launcher's view bounds it, and `LAUNCH_ASKS` does not
//! speak of it: a launch grants the child each capability its entry asks
//! under an ask the launch's rules grant (`crate::rules`), the stricter of
//! the child's image grant and the rules of its job's creation path, when the
//! table holds it. An ask the rules leave to consent, or withhold, is left
//! out, never referred: a referral names paths, volumes and spaces alone.
//!
//! The floor's names (`process_abi::FLOOR_NAMES`), `timed` among them, are
//! held besides: names of no named capability's form, so no entry can ask
//! one, which the table admits and every install carries a copy of whatever
//! the launched entry asks ([`Table::floor`]). Nothing here makes a syscall.

use alloc::vec::Vec;

use app_manifest::Ask;
use app_manifest::forms::is_capability;
use process_abi::FLOOR_NAMES;

use crate::rules::{Rule, Rules};

/// The named capabilities a session's view holds at most: a child's granted
/// table's entries (`process_abi::GRANTED_MAX`).
pub const NAMED_MAX: usize = process_abi::GRANTED_MAX;

/// The named capabilities one launch grants at most, the floor's entries the
/// table holds ([`Table::floor`]) among them: a child's granted table's
/// entries but the one its job badge takes (`viewd_labels::JOB_NAME`).
pub const GRANTED_PER_LAUNCH: usize = process_abi::GRANTED_MAX - 1;

/// Why a window of named capabilities was not added to the [`Table`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused
{
    /// A name is neither of a named capability's form
    /// (`app_manifest::forms::is_capability`) nor one of the floor's
    /// (`process_abi::FLOOR_NAMES`), or the window or the table holds it
    /// already.
    Invalid,
    /// The table would hold more than [`NAMED_MAX`].
    Limit,
    /// The table's memory could not be had.
    Memory,
}

/// The session's named capabilities, each under its name, in the order they
/// were added; at most [`NAMED_MAX`], no two of one name.
#[derive(Debug, Default)]
pub struct Table
{
    entries: Vec<(Vec<u8>, u64)>,
}

impl Table
{
    /// A table that holds nothing: a session no named capability was handed.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            entries: Vec::new(),
        }
    }

    /// Add `window`, each name with the capability it names, all or none.
    ///
    /// # Errors
    ///
    /// [`Refused::Invalid`] for a name neither of a named capability's form
    /// nor one of the floor's, or one an earlier entry of `window` or the
    /// table holds;
    /// [`Refused::Limit`] when the table would then hold more than
    /// [`NAMED_MAX`]; [`Refused::Memory`] when its memory cannot be had. The
    /// table is unchanged on every refusal.
    pub fn add(&mut self, window: &[(&[u8], u64)]) -> Result<(), Refused>
    {
        for (index, &(name, _)) in window.iter().enumerate()
        {
            let earlier = window.get(..index).unwrap_or_default();
            if !(is_capability(name) || is_floor(name))
                || earlier.iter().any(|&(other, _)| other == name)
                || self.get(name).is_some()
            {
                return Err(Refused::Invalid);
            }
        }
        if self.entries.len().saturating_add(window.len()) > NAMED_MAX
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
            .extend(names.into_iter().zip(window.iter().map(|&(_, cap)| cap)));
        Ok(())
    }

    /// The capability the table holds under `name`.
    #[must_use]
    pub fn get(&self, name: &[u8]) -> Option<u64>
    {
        self.entries
            .iter()
            .find(|(held, _)| held.as_slice() == name)
            .map(|&(_, cap)| cap)
    }

    /// The count of capabilities the table holds.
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

    /// The floor's entries the table holds, each name with its capability,
    /// in the order of `process_abi::FLOOR_NAMES`: what every install
    /// carries a copy of, before the capabilities its launch grants, whatever
    /// the launched entry asks.
    pub fn floor(&self) -> impl Iterator<Item = (&'static [u8], u64)> + '_
    {
        FLOOR_NAMES
            .iter()
            .filter_map(|name| self.get(name.as_bytes()).map(|cap| (name.as_bytes(), cap)))
    }
}

/// Whether `name` is one of the floor's (`process_abi::FLOOR_NAMES`).
fn is_floor(name: &[u8]) -> bool
{
    FLOOR_NAMES.iter().any(|floor| floor.as_bytes() == name)
}

/// What a launch does with one named capability its entry asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome
{
    /// Granted: a copy of the table's capability, which the launch makes.
    Given(u64),
    /// Left out: the launch's rules do not grant the ask, but leave it to
    /// consent or withhold it.
    NotGranted(Rule),
    /// Left out: the rules grant the ask, and the table does not hold the
    /// capability.
    NotHeld,
    /// Left out: the launch grants [`GRANTED_PER_LAUNCH`] already, the
    /// floor's entries counted.
    NoRoom,
}

/// What a launch under `rules` does with each named capability `asks`, the
/// launched entry's, asks for, in the order of its asks, each name once:
/// [`Outcome::Given`] the table's capability for an ask `rules` grant and
/// `table` holds, up to [`GRANTED_PER_LAUNCH`] of them less the floor's
/// entries `table` holds, which the install carries first, and every other
/// left out.
#[must_use]
pub fn granted<'a>(table: &Table, asks: &[Ask<'a>], rules: &Rules) -> Vec<(&'a [u8], Outcome)>
{
    let mut decided: Vec<(&'a [u8], Outcome)> = Vec::new();
    let mut given = 0usize;
    let room = GRANTED_PER_LAUNCH.saturating_sub(table.floor().count());
    for ask in asks
    {
        let &Ask::Capability(name) = ask
        else
        {
            continue;
        };
        // A floor name is carried by every install, never as an ask: no
        // manifest's ask is of its form, and a second copy would repeat a
        // name of the child's granted table.
        if is_floor(name) || decided.iter().any(|&(held, _)| held == name)
        {
            continue;
        }
        let outcome = match (rules.rule(ask), table.get(name))
        {
            (Rule::Granted, Some(_)) if given >= room => Outcome::NoRoom,
            (Rule::Granted, Some(cap)) =>
            {
                given = given.saturating_add(1);
                Outcome::Given(cap)
            }
            (Rule::Granted, None) => Outcome::NotHeld,
            (rule @ (Rule::OnConsent | Rule::Withheld), _) => Outcome::NotGranted(rule),
        };
        decided.push((name, outcome));
    }
    decided
}

#[cfg(test)]
mod tests;
