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
//!
//! With `viewd_labels::VIEW_MACHINE_GRANTS` the session's profile's grants
//! in the statement are read through the same handle, beside image policy's
//! grants ceiling at the digest sessiond accepted ([`read_grants`]).

use ipc::viewd_labels::Grants;
use objsig::app::listing::{Contents, Listing};
use objsig::app::set::Set;
use std::os::seraph::{
    VerifiedRole, namespace_lookup_file, read_member, read_verified, root_dir_cap,
};
use viewd_compose::rules::{self, MachineGrants};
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

/// The session's machine grants `grants` names, with
/// `viewd_labels::VIEW_MACHINE_GRANTS`: its profile's grants in the
/// statement, read through the verified-index handle `handle`
/// (`READ_MEMBER`), and image policy's grants ceiling,
/// [`rules::CEILING_PATH`], read through procmgr's verified
/// read in the configuration role, taken only when the ceiling's body is the
/// one sessiond accepted (`MachineGrants::take`). A machine line the ceiling
/// bounds in neither scope is logged: it gives no app an ask. `None` for
/// grants that name no ceiling, one the statement does not hold, and, logged,
/// grants or a ceiling that cannot be read or are not taken: the session's
/// launches then apply its image grants alone.
pub(crate) fn read_grants(grants: &Grants<'_>, handle: u64) -> Option<MachineGrants>
{
    let accepted = grants.ceiling?;
    let Some(member) = rules::machine_grants_member(grants.profile)
    else
    {
        std::os::seraph::log!(error: "machine grants not taken: the profile's name is not a label");
        return None;
    };
    let refused = |what: &dyn core::fmt::Display| {
        std::os::seraph::log!(error: "machine grants {member} not taken, none of its lines applies: {what}");
    };
    let body = match read_member(handle, &member)
    {
        Ok(body) => body,
        // A statement that grants the profile nothing holds no such member.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) =>
        {
            refused(&e);
            return None;
        }
    };
    let path = rules::CEILING_PATH;
    let (cap, size) = namespace_lookup_file(root_dir_cap(), path)
        .map_err(|e| refused(&format_args!("{path}: {e}")))
        .ok()?;
    let ceiling = read_verified(cap, size, path, VerifiedRole::Configuration)
        .map_err(|e| refused(&format_args!("{path}: {e}")))
        .ok()?;
    let taken = MachineGrants::take(
        grants.profile,
        body.bytes(),
        ceiling.bytes(),
        (ceiling.body_digest(), accepted),
    )
    .map_err(|e| refused(&format_args!("{e:?}")))
    .ok()?;
    std::os::seraph::log!("machine grants {member} taken");
    for (identifier, entry) in taken.unbounded()
    {
        std::os::seraph::log!(
            warn: "machine grants {member}: {identifier} {entry} beyond the ceiling in every scope, no ask given"
        );
    }
    Some(taken)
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
