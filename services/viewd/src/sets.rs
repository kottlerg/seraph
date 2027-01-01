// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/sets.rs

//! The session's sets, read through procmgr's verified read in the
//! configuration role, with their sub-listings, and the machine set after
//! them (`crate::machine`), composed (`viewd_compose`). A row is taken only
//! when the view service's own tree, the session's, trusts its root, which
//! procmgr answers once for each root (`QUERY_ROOT`): a scope the profile's
//! `trust` rule excludes gives its tree no root, so its apps are refused here
//! and procmgr refuses a launch of them in any case.

use ipc::viewd_errors;
use ipc::viewd_labels::Grants;
use ipc::{IpcMessage, procmgr_errors, procmgr_labels};
use objsig::app::listing::{Contents, Listing};
use objsig::app::set::{Row, Set};
use objsig::enrol::Pin;
use std::os::seraph::{
    VerifiedRole, namespace_lookup_file, read_verified, root_dir_cap, startup_info,
};
use viewd_compose::rules::{self, SessionGrants};
use viewd_compose::{Composer, Notice, RootScope, Roots, View};

use crate::apps::{Unread, read_bounded};
use crate::bound::{Bound, CALL_TIMEOUT_MS};

/// The composition of a session's sets, with each set's install path and
/// store directory, by the set's index, and the roots it asked about, with
/// their scopes.
pub(crate) struct Composed
{
    pub(crate) view: View,
    pub(crate) paths: Vec<Vec<u8>>,
    pub(crate) stores: Vec<Vec<u8>>,
    pub(crate) roots: Roots,
}

/// The scope this view service's tree gives the root `pin` pins, as
/// procmgr's `QUERY_ROOT` answers it (services/procmgr/docs/ipc-interface.md
/// § Label 59: `QUERY_ROOT`); `None` when it trusts the root in no scope. A
/// call that fails, or an answer that does not read, is logged and taken as no
/// scope, so the row is refused.
fn trusted(pin: &Pin) -> Option<RootScope>
{
    let request = procmgr_labels::QueryRootRequest { pin: *pin };
    let msg = IpcMessage::builder(procmgr_labels::QUERY_ROOT)
        .words(0, &request.words())
        .build();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(startup_info().procmgr_endpoint, &msg, ipc_buf) };
    let scope = reply.ok().and_then(|reply| {
        (reply.label == procmgr_errors::SUCCESS)
            .then(|| procmgr_labels::RootScope::decode(&reply, 0).map(|root| root.scope))
            .flatten()
    });
    match scope
    {
        Some(procmgr_labels::TRUST_SCOPE_SYSTEM) => Some(RootScope::System),
        Some(procmgr_labels::TRUST_SCOPE_MACHINE) => Some(RootScope::Machine),
        Some(procmgr_labels::TRUST_SCOPE_OWNER) => Some(RootScope::Owner),
        Some(_) => None,
        None =>
        {
            std::os::seraph::log!(error: "procmgr did not answer the scope of a root");
            None
        }
    }
}

/// Take `row` of set `set` into `composer` when the session's tree trusts
/// its root, which `roots` keeps the answers for; refuse it otherwise.
pub(crate) fn take(composer: &mut Composer, roots: &mut Roots, set: usize, row: &Row<'_>)
{
    if roots.trusts(row.pin, trusted)
    {
        composer.row(
            set,
            row.identifier,
            row.pin,
            row.seal_hash,
            row.commands.iter(),
        );
    }
    else
    {
        composer.untrusted(set, row.identifier);
    }
}

/// The session's image grants `grants` names, with [`ipc::viewd_labels::VIEW_GRANTS`]:
/// its profile's grants file, read through procmgr's verified read in the
/// configuration role, as a set is, and taken only when its body is the one
/// sessiond accepted under the grants directory's signed index
/// (`SessionGrants::take`), with the root that verified it. `None` for
/// grants that name none, and, logged, when the file cannot be read or is
/// not taken: the session's launches then apply the rest of its grants.
pub(crate) fn read_grants(grants: &Grants<'_>) -> Option<SessionGrants>
{
    let accepted = grants.image?;
    let Some(path) = rules::grants_path(grants.profile)
    else
    {
        std::os::seraph::log!(error: "image grants not taken: the profile's name is not a label");
        return None;
    };
    let refused = |what: &dyn core::fmt::Display| {
        std::os::seraph::log!(error: "image grants {path} not taken, none of its lines applies: {what}");
    };
    let (cap, size) = namespace_lookup_file(root_dir_cap(), &path)
        .map_err(|e| refused(&e))
        .ok()?;
    let data = read_verified(cap, size, &path, VerifiedRole::Configuration)
        .map_err(|e| refused(&e))
        .ok()?;
    SessionGrants::take(
        grants.profile,
        data.bytes(),
        (data.body_digest(), accepted),
        data.root_pin(),
    )
    .inspect(|_| std::os::seraph::log!("image grants {path} taken"))
    .map_err(|e| refused(&format_args!("{e:?}")))
    .ok()
}

/// Read the set at `path` and take its rows, those of its sub-listings
/// included, into `composer` as set `set`, each as [`take`] does.
///
/// # Errors
///
/// `SET_REFUSED`, logged, when the set or a sub-listing cannot be read, does
/// not verify or does not parse.
fn read_set(composer: &mut Composer, roots: &mut Roots, set: usize, path: &str) -> Result<(), u64>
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
                take(composer, roots, set, &row);
            }
        }
        Contents::Listings(references) =>
        {
            let (directory, name) = path
                .rsplit_once('/')
                .ok_or_else(|| refused(&"its path names no directory"))?;
            for (index, reference) in references.iter().enumerate()
            {
                let listing_path = format!("{path}.{index}");
                // Never past the length the signed set gives the listing, so
                // the file's server does not choose what is read.
                let len = usize::try_from(reference.len).unwrap_or(usize::MAX);
                let bound = Bound::start(CALL_TIMEOUT_MS);
                let bytes = read_bounded(
                    &bound,
                    directory.as_bytes(),
                    &format!("{name}.{index}"),
                    len,
                )
                .map_err(|why| match why
                {
                    Unread::Failed => refused(&format_args!("{listing_path} does not read")),
                    Unread::TooLong => refused(&format_args!(
                        "{listing_path} is longer than the set states"
                    )),
                })?;
                let listing = Listing::open(&bytes, &parsed.contents, index)
                    .map_err(|e| refused(&format_args!("{listing_path}: {e:?}")))?;
                for row in &listing.items()
                {
                    take(composer, roots, set, &row);
                }
            }
        }
    }
    Ok(())
}

/// Read and compose the sets at `paths`, in the profile's order, then the
/// machine set of the statement `machine` is a verified-index handle on, when
/// there is one: an app the image's sets hold already keeps their root
/// (`Notice::SecondRoot`). A row of a root the session's tree does not trust
/// is refused (`Notice::Untrusted`).
///
/// # Errors
///
/// `INVALID_ARGUMENT` for a path that is not a set's install path (an
/// absolute path ending `.set`, in UTF-8); `SET_REFUSED` as [`read_set`].
/// A machine set refused fails nothing (`crate::machine::read`).
pub(crate) fn compose<'p>(
    paths: impl Iterator<Item = &'p [u8]>,
    machine: Option<u64>,
) -> Result<Composed, u64>
{
    let mut composer = Composer::new();
    let mut roots = Roots::new();
    let mut held = Vec::new();
    let mut stores = Vec::new();
    for (set, path) in paths.enumerate()
    {
        let store = viewd_compose::store_of(path).ok_or(viewd_errors::INVALID_ARGUMENT)?;
        let text = core::str::from_utf8(path).map_err(|_| viewd_errors::INVALID_ARGUMENT)?;
        read_set(&mut composer, &mut roots, set, text)?;
        held.push(path.to_vec());
        stores.push(store.to_vec());
    }
    if let Some(handle) = machine
    {
        crate::machine::read((&mut composer, &mut roots), held.len(), handle);
        held.push(crate::machine::SET_PATH.to_vec());
        stores.push(crate::machine::STORE.to_vec());
    }
    Ok(Composed {
        view: composer.finish(),
        paths: held,
        stores,
        roots,
    })
}

/// Whether `notice` reports a refused row, which `INIT`'s reply counts.
pub(crate) const fn is_refused_row(notice: &Notice) -> bool
{
    matches!(
        notice,
        Notice::SecondRoot { .. }
            | Notice::TwoSeals { .. }
            | Notice::AppsFull { .. }
            | Notice::Untrusted { .. }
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
        Notice::Untrusted {
            identifier,
            set: index,
        } => std::os::seraph::log!(
            warn: "{}: {} refused: this session does not trust its root",
            set(index),
            text(identifier)
        ),
    }
}
