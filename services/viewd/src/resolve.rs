// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/resolve.rs

//! `RESOLVE_COMMAND` and `RESOLVE_APP`: a name of `/commands`, or an app's
//! identifier and an entry's name or executable, resolved to the
//! `CREATE_FROM_APP` block of the app and entry, with the app's directory
//! and, for an interpreted entry, its interpreter's
//! (services/viewd/docs/ipc-interface.md). The leader's resolver resolves in
//! the session view, a server session's as it is bounded once adopted, and
//! is answered the store directories; a job badge
//! resolves in the view it names and is answered the view service's own
//! read-only trees of the apps, so no launcher is handed a store directory.

use ipc::viewd_labels::{EntryBy, ResolveAnswer};
use ipc::{IpcMessage, viewd_errors};
use objsig::app::seal::Seal;
use objsig::app::{SEAL_OBJECT_MAX, store};
use std::os::seraph::root_dir_cap;
use viewd_compose::App;
use viewd_compose::resolve::{ByExec, Resolvable};

use crate::apps::{Unread, read_bounded};
use crate::bound::{Bound, CALL_TIMEOUT_MS};
use crate::tree::Viewd;
use crate::walk::{self, Unreached};

/// The rights of a store directory a launcher is given: read and run, the
/// rights `CREATE_FROM_APP` and `READ_APP_FILE` read it with.
pub(crate) const DIRECTORY_RIGHTS: namespace_protocol::NamespaceRights =
    namespace_protocol::NamespaceRights::from_raw(
        namespace_protocol::rights::LOOKUP
            | namespace_protocol::rights::READDIR
            | namespace_protocol::rights::STAT
            | namespace_protocol::rights::READ
            | namespace_protocol::rights::EXEC,
    );

/// The error code of a walk to a store directory that reached none. The walk
/// starts at the session's vfsd root, which no launch view's bound holds
/// back, so `Busy` there is a server out of its contract.
const fn walk_error(unreached: Unreached) -> u64
{
    match unreached
    {
        Unreached::Absent => viewd_errors::NOT_FOUND,
        Unreached::Busy | Unreached::Held | Unreached::Failed => viewd_errors::IO_ERROR,
    }
}

/// Who asks a resolve, which decides what it answers from and with.
pub(crate) enum Asker
{
    /// The leader's resolver: the session view, whether it holds
    /// `/commands` and the apps its `/apps` lists (`None` for every app),
    /// answered with store directories. Every session view holds them all
    /// but a server session's once adopted (`Asker::leader`).
    Leader
    {
        commands: bool,
        apps: Option<Vec<usize>>,
    },
    /// A job badge: the view it names, whether it holds `/commands` and the
    /// apps its `/apps` lists (`None` for every app), answered with the
    /// view service's trees of the apps.
    Job
    {
        commands: bool,
        apps: Option<Vec<usize>>,
    },
}

impl Asker
{
    /// The leader's resolver in `viewd`'s session: bounded, in a server
    /// session once `ADOPT_LEADER` composed its view, by what that view holds
    /// (`/commands` as its holdings do, the apps `Launches::server_apps`
    /// lists); unbounded in any other session, and before `ADOPT_LEADER`,
    /// when only sessiond resolves on it, for the leader it starts.
    pub(crate) fn leader(viewd: &Viewd) -> Self
    {
        if viewd.is_server() && viewd.launches().leader().is_some()
        {
            Self::Leader {
                commands: viewd
                    .session_holdings()
                    .access(viewd_compose::launch::Entry::Commands)
                    .is_some(),
                apps: viewd.launches().server_apps().map(<[usize]>::to_vec),
            }
        }
        else
        {
            Self::Leader {
                commands: Resolvable::SESSION.commands,
                apps: None,
            }
        }
    }

    /// What the resolve answers from.
    fn resolvable(&self) -> Resolvable<'_>
    {
        match self
        {
            Self::Leader { commands, apps } | Self::Job { commands, apps } => Resolvable {
                commands: *commands,
                apps: apps.as_deref(),
            },
        }
    }
}

/// The directory of the view's app at `index` that `asker` is answered:
/// for the leader its store directory, walked to from the session's vfsd
/// root; for a job badge the root of the view service's read-only tree of
/// the app.
fn directory(viewd: &Viewd, asker: &Asker, index: usize, ipc_buf: *mut u64) -> Result<u64, u64>
{
    if let Asker::Job { .. } = asker
    {
        return viewd.bundle(index).ok_or(viewd_errors::OUT_OF_MEMORY);
    }
    let path = viewd.app_directory(index).ok_or(viewd_errors::NOT_FOUND)?;
    let bound = Bound::start(CALL_TIMEOUT_MS);
    walk::directory(&bound, root_dir_cap(), &path, DIRECTORY_RIGHTS, ipc_buf).map_err(walk_error)
}

/// Resolve the command `name` for `asker`: the reply carrying its app's
/// block and directory, and its interpreter's directory when the entry is
/// interpreted.
///
/// # Errors
///
/// `NOT_FOUND` when the asker's view holds no `/commands`, `/commands`
/// holds no such name, the entry's interpreter is no app of the session
/// view, or a store directory is absent; `SEAL_MISMATCH` when the app's
/// seal is not its row's (its body's SHA-512 is not the seal hash), does not
/// parse, or holds no entry of the command's name; `IO_ERROR` when the seal
/// cannot be read, a walk fails, or the app block does not encode;
/// `OUT_OF_MEMORY` when a tree's root cannot be minted.
pub(crate) fn resolve(
    viewd: &Viewd,
    asker: &Asker,
    name: &[u8],
    ipc_buf: *mut u64,
) -> Result<IpcMessage, u64>
{
    if !asker.resolvable().command()
    {
        return Err(viewd_errors::NOT_FOUND);
    }
    let command = viewd.view().command(name).ok_or(viewd_errors::NOT_FOUND)?;
    resolve_entry(
        viewd,
        asker,
        command.app,
        (EntryBy::Name(&command.entry), viewd_errors::SEAL_MISMATCH),
        ipc_buf,
    )
}

/// Resolve the entry `by` names of the app `identifier` for `asker`,
/// hidden or not: the reply as [`resolve`]'s.
///
/// # Errors
///
/// `NOT_FOUND` when the asker's `/apps` does not list `identifier`, its
/// seal holds no entry of the name or none that runs the executable, or as
/// [`resolve`]; `EXEC_AMBIGUOUS` when two or more entries run the
/// executable; `SEAL_MISMATCH`, `IO_ERROR` and `OUT_OF_MEMORY` as
/// [`resolve`].
pub(crate) fn resolve_app(
    viewd: &Viewd,
    asker: &Asker,
    identifier: &[u8],
    by: EntryBy<'_>,
    ipc_buf: *mut u64,
) -> Result<IpcMessage, u64>
{
    let index = viewd
        .view()
        .app(identifier)
        .map(|(index, _)| index)
        .filter(|&index| asker.resolvable().app(index))
        .ok_or(viewd_errors::NOT_FOUND)?;
    resolve_entry(viewd, asker, index, (by, viewd_errors::NOT_FOUND), ipc_buf)
}

/// The signed seal of the view's app at `index`, read from its store
/// directory, whose body's SHA-512 is the app's seal hash.
///
/// # Errors
///
/// `NOT_FOUND` when the view holds no such app; `IO_ERROR` when the seal
/// cannot be read; `SEAL_MISMATCH` when it is longer than a seal object, no
/// byte of it read, does not split, or its body's hash is not the row's.
pub(crate) fn seal_object(viewd: &Viewd, index: usize) -> Result<Vec<u8>, u64>
{
    let app: &App = viewd
        .view()
        .apps()
        .get(index)
        .ok_or(viewd_errors::NOT_FOUND)?;
    let directory = viewd.app_directory(index).ok_or(viewd_errors::NOT_FOUND)?;
    let bound = Bound::start(CALL_TIMEOUT_MS);
    let object =
        read_bounded(&bound, &directory, store::SEAL, SEAL_OBJECT_MAX).map_err(|why| match why
        {
            Unread::Failed => viewd_errors::IO_ERROR,
            Unread::TooLong => viewd_errors::SEAL_MISMATCH,
        })?;
    let signed = objsig::trailer::split(&object).map_err(|_| viewd_errors::SEAL_MISMATCH)?;
    if crypto::sha512(signed.body()) != app.seal_hash
    {
        return Err(viewd_errors::SEAL_MISMATCH);
    }
    Ok(object)
}

/// Resolve the entry `by` names of the view's app at `index` for
/// `asker`, read from the app's seal once its hash is checked: the reply as
/// [`resolve`]'s, and `absent` when the seal holds no entry of the name.
fn resolve_entry(
    viewd: &Viewd,
    asker: &Asker,
    index: usize,
    (by, absent): (EntryBy<'_>, u64),
    ipc_buf: *mut u64,
) -> Result<IpcMessage, u64>
{
    let view = viewd.view();
    let app: &App = view.apps().get(index).ok_or(viewd_errors::NOT_FOUND)?;
    let object = seal_object(viewd, index)?;
    let signed = objsig::trailer::split(&object).map_err(|_| viewd_errors::SEAL_MISMATCH)?;
    let seal = Seal::parse(signed.body()).map_err(|_| viewd_errors::SEAL_MISMATCH)?;
    let name = match by
    {
        EntryBy::Name(name) => name,
        EntryBy::Exec(exec) =>
        {
            let entries = seal.entries();
            let running = entries.iter().map(|entry| (entry.name, entry.exec));
            viewd_compose::resolve::by_exec(running, exec).map_err(|why| match why
            {
                ByExec::Absent => viewd_errors::NOT_FOUND,
                ByExec::Ambiguous => viewd_errors::EXEC_AMBIGUOUS,
            })?
        }
    };
    let entry = seal.entry(name).ok_or(absent)?;
    let interpreter = match entry.interpreted
    {
        None => None,
        Some(interpreter) =>
        {
            let (index, _) = view
                .app(interpreter.identifier)
                .filter(|(_, held)| held.pin == *interpreter.pin)
                .ok_or(viewd_errors::NOT_FOUND)?;
            Some(index)
        }
    };
    let answer = ResolveAnswer {
        interpreted: interpreter.is_some(),
        pin: app.pin,
        seal_hash: app.seal_hash,
        identifier: &app.identifier,
        entry: entry.name,
    };
    let directory_cap = directory(viewd, asker, index, ipc_buf)?;
    let interpreter_cap = match interpreter.map(|index| directory(viewd, asker, index, ipc_buf))
    {
        None => None,
        Some(Ok(cap)) => Some(cap),
        Some(Err(code)) =>
        {
            let _ = syscall::cap_delete(directory_cap);
            return Err(code);
        }
    };
    answer.reply(directory_cap, interpreter_cap).ok_or_else(|| {
        let _ = syscall::cap_delete(directory_cap);
        if let Some(cap) = interpreter_cap
        {
            let _ = syscall::cap_delete(cap);
        }
        viewd_errors::IO_ERROR
    })
}
