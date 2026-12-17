// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/machine.rs

//! The machine set: the `apps.set` of the machine's provisioning statement
//! (docs/signing.md § Scopes, docs/application-model.md § Stores and sets),
//! which an `INIT` of `viewd_labels::VIEW_MACHINE_SET` carries a
//! verified-index handle on. Its set file and each sub-listing are read
//! through the handle (procmgr's `READ_MEMBER`), so each verifies under a
//! root image policy admits and is the file the statement's index names. A
//! set whose `sequence` is below the request's mark, the highest sessiond has
//! seen this boot, is refused and logged, and none of its apps is composed:
//! a statement put back to an older one does not take back an app. The
//! set's store is [`STORE`].

use objsig::app::listing::{Contents, Listing};
use objsig::app::set::Set;
use std::os::seraph::read_member;
use viewd_compose::{Composer, Roots};

use crate::sets;

/// The statement's member that holds the machine set.
pub(crate) const SET_NAME: &str = "apps.set";

/// The install path the machine set's notices name it by.
pub(crate) const SET_PATH: &[u8] = b"/data/machine/config/apps.set";

/// The machine set's store (docs/filesystem-layout.md).
pub(crate) const STORE: &[u8] = b"/data/machine/apps";

/// Read the machine set through the verified-index handle `handle` and take
/// its rows, those of its sub-listings included, into the composer of
/// `composing` as set `set`, each as `sets::take` does with its roots,
/// unless its `sequence` is below `mark`: the sequence the view
/// accepted, the set's own when it took the rows and `mark` when it refused
/// the set. A set that cannot be read, does not verify or does not parse is
/// refused, logged, as one below the mark is, and composes no row: the
/// session runs on the image's sets.
pub(crate) fn read(
    composing: (&mut Composer, &mut Roots),
    set: usize,
    handle: u64,
    mark: u64,
) -> u64
{
    match take(composing, set, handle, mark)
    {
        Ok(sequence) =>
        {
            std::os::seraph::log!("machine set of sequence {sequence} composed");
            sequence
        }
        Err(why) =>
        {
            std::os::seraph::log!(warn: "machine set refused: {why}");
            mark
        }
    }
}

/// [`read`]'s steps: the accepted sequence, or why the set was refused.
fn take(
    (composer, roots): (&mut Composer, &mut Roots),
    set: usize,
    handle: u64,
    mark: u64,
) -> Result<u64, String>
{
    let data = read_member(handle, SET_NAME).map_err(|e| format!("{SET_NAME}: {e}"))?;
    let parsed = Set::parse(data.bytes()).map_err(|e| format!("{SET_NAME}: {e:?}"))?;
    if parsed.sequence < mark
    {
        return Err(format!(
            "its sequence {} is below {mark}, which this boot has seen",
            parsed.sequence
        ));
    }
    // The rows are taken only once every listing has read, so a refused
    // set composes none of them.
    let mut listings = Vec::new();
    if let Contents::Listings(references) = &parsed.contents
    {
        for (index, _) in references.iter().enumerate()
        {
            let name = format!("{SET_NAME}.{index}");
            let bytes = read_member(handle, &name).map_err(|e| format!("{name}: {e}"))?;
            listings.push((name, bytes));
        }
    }
    match &parsed.contents
    {
        Contents::Inline(rows) =>
        {
            for row in rows
            {
                sets::take(composer, roots, set, &row);
            }
        }
        Contents::Listings(_) =>
        {
            let mut opened = Vec::new();
            for (index, (name, bytes)) in listings.iter().enumerate()
            {
                let listing = Listing::open(bytes.bytes(), &parsed.contents, index)
                    .map_err(|e| format!("{name}: {e:?}"))?;
                opened.push(listing);
            }
            for listing in &opened
            {
                for row in &listing.items()
                {
                    sets::take(composer, roots, set, &row);
                }
            }
        }
    }
    Ok(parsed.sequence)
}
