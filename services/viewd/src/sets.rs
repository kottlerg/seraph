// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/sets.rs

//! The session's sets, read through procmgr's verified read in the
//! configuration role, with their sub-listings, and the machine set after
//! them (`crate::machine`), composed (`viewd_compose`).

use ipc::viewd_errors;
use ipc::viewd_labels::MachineSet;
use objsig::app::listing::{Contents, Listing};
use objsig::app::set::{Row, Set};
use std::os::seraph::{VerifiedRole, namespace_lookup_file, read_verified, root_dir_cap};
use viewd_compose::{Composer, Notice, View};

/// The composition of a session's sets, with each set's install path and
/// store directory, by the set's index, and the machine set's sequence the
/// view accepted (`crate::machine::read`; 0 with no machine set).
pub(crate) struct Composed
{
    pub(crate) view: View,
    pub(crate) paths: Vec<Vec<u8>>,
    pub(crate) stores: Vec<Vec<u8>>,
    pub(crate) sequence: u64,
}

/// Take `row` of set `set` into `composer`.
pub(crate) fn take(composer: &mut Composer, set: usize, row: &Row<'_>)
{
    composer.row(
        set,
        row.identifier,
        row.pin,
        row.seal_hash,
        row.commands.iter(),
    );
}

/// Read the set at `path` and take its rows, those of its sub-listings
/// included, into `composer` as set `set`.
///
/// # Errors
///
/// `SET_REFUSED`, logged, when the set or a sub-listing cannot be read, does
/// not verify or does not parse.
fn read_set(composer: &mut Composer, set: usize, path: &str) -> Result<(), u64>
{
    let refused = |what: &dyn core::fmt::Display| {
        std::os::seraph::log!(error: "set {path} refused: {what}");
        viewd_errors::SET_REFUSED
    };
    let (cap, size) = namespace_lookup_file(root_dir_cap(), path).map_err(|e| refused(&e))?;
    let data =
        read_verified(cap, size, path, VerifiedRole::Configuration).map_err(|e| refused(&e))?;
    let parsed = Set::parse(data.bytes()).map_err(|e| refused(&format_args!("{e:?}")))?;
    match parsed.contents
    {
        Contents::Inline(rows) =>
        {
            for row in &rows
            {
                take(composer, set, &row);
            }
        }
        Contents::Listings(references) =>
        {
            for (index, _) in references.iter().enumerate()
            {
                let listing_path = format!("{path}.{index}");
                let bytes = std::fs::read(&listing_path).map_err(|e| refused(&e))?;
                let listing = Listing::open(&bytes, &parsed.contents, index)
                    .map_err(|e| refused(&format_args!("{listing_path}: {e:?}")))?;
                for row in &listing.items()
                {
                    take(composer, set, &row);
                }
            }
        }
    }
    Ok(())
}

/// Read and compose the sets at `paths`, in the profile's order, then the
/// machine set `machine` names, when it names one: an app the image's sets
/// hold already keeps their root (`Notice::SecondRoot`).
///
/// # Errors
///
/// `INVALID_ARGUMENT` for a path that is not a set's install path (an
/// absolute path ending `.set`, in UTF-8); `SET_REFUSED` as [`read_set`].
/// A machine set refused fails nothing (`crate::machine::read`).
pub(crate) fn compose<'p>(
    paths: impl Iterator<Item = &'p [u8]>,
    machine: Option<MachineSet>,
) -> Result<Composed, u64>
{
    let mut composer = Composer::new();
    let mut held = Vec::new();
    let mut stores = Vec::new();
    for (set, path) in paths.enumerate()
    {
        let store = viewd_compose::store_of(path).ok_or(viewd_errors::INVALID_ARGUMENT)?;
        let text = core::str::from_utf8(path).map_err(|_| viewd_errors::INVALID_ARGUMENT)?;
        read_set(&mut composer, set, text)?;
        held.push(path.to_vec());
        stores.push(store.to_vec());
    }
    let sequence = machine.map_or(0, |machine| {
        let accepted =
            crate::machine::read(&mut composer, held.len(), machine.handle, machine.mark);
        held.push(crate::machine::SET_PATH.to_vec());
        stores.push(crate::machine::STORE.to_vec());
        accepted
    });
    Ok(Composed {
        view: composer.finish(),
        paths: held,
        stores,
        sequence,
    })
}

/// Whether `notice` reports a refused row, which `INIT`'s reply counts.
pub(crate) const fn is_refused_row(notice: &Notice) -> bool
{
    matches!(
        notice,
        Notice::SecondRoot { .. } | Notice::TwoSeals { .. } | Notice::AppsFull { .. }
    )
}

/// Log `notice`, naming the set by its install path in `paths`.
pub(crate) fn log_notice(notice: &Notice, paths: &[Vec<u8>])
{
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let set = |index: &usize| {
        paths
            .get(*index)
            .map_or_else(String::new, |path| text(path))
    };
    match notice
    {
        Notice::SecondRoot {
            identifier,
            set: index,
        } => std::os::seraph::log!(
            warn: "{}: {} under a second root refused; the first root keeps it",
            set(index),
            text(identifier)
        ),
        Notice::TwoSeals {
            identifier,
            set: index,
        } => std::os::seraph::log!(
            warn: "{}: {} under its root with another seal hash: {} refused",
            set(index),
            text(identifier),
            text(identifier)
        ),
        Notice::AppsFull {
            identifier,
            set: index,
        } => std::os::seraph::log!(
            warn: "{}: {} refused: the view holds {} apps",
            set(index),
            text(identifier),
            viewd_compose::APPS_MAX
        ),
        Notice::SharedCommand { name } => std::os::seraph::log!(
            warn: "command {} exported by two or more apps: listed only under their qualified names",
            text(name)
        ),
        Notice::QualifiedTooLong {
            identifier,
            command,
        } => std::os::seraph::log!(
            warn: "command {} of {}: its qualified name is too long, absent",
            text(command),
            text(identifier)
        ),
        Notice::CommandsFull { name } => std::os::seraph::log!(
            warn: "command {} absent: /commands holds {} names",
            text(name),
            viewd_compose::COMMANDS_MAX
        ),
    }
}
