// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/resolve.rs

//! `RESOLVE_COMMAND` and `RESOLVE_APP`: a name of `/commands`, or an app's
//! identifier and an entry's name, resolved to the `CREATE_FROM_APP` block
//! of the app and entry, with the app's store directory and, for an
//! interpreted entry, its interpreter's (services/viewd/docs/ipc-interface.md).

use ipc::viewd_labels::ResolveAnswer;
use ipc::{IpcMessage, viewd_errors};
use objsig::app::seal::Seal;
use objsig::app::store;
use std::os::seraph::root_dir_cap;
use viewd_compose::App;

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

/// The error code of a walk to a store directory that reached none.
const fn walk_error(unreached: Unreached) -> u64
{
    match unreached
    {
        Unreached::Absent => viewd_errors::NOT_FOUND,
        Unreached::Failed => viewd_errors::IO_ERROR,
    }
}

/// The store directory of the view's app at `index`, walked to from the
/// session's vfsd root.
fn directory(viewd: &Viewd, index: usize, ipc_buf: *mut u64) -> Result<u64, u64>
{
    let path = viewd.app_directory(index).ok_or(viewd_errors::NOT_FOUND)?;
    walk::directory(root_dir_cap(), &path, DIRECTORY_RIGHTS, ipc_buf).map_err(walk_error)
}

/// Resolve the command `name` of `viewd`'s view: the reply carrying its
/// app's block and directory, and its interpreter's directory when the entry
/// is interpreted.
///
/// # Errors
///
/// `NOT_FOUND` when `/commands` holds no such name, or the entry's
/// interpreter is no app of the view, or a store directory is absent;
/// `SEAL_MISMATCH` when the app's seal is not its row's (its body's SHA-512
/// is not the seal hash), does not parse, or holds no entry of the command's
/// name; `IO_ERROR` when the seal cannot be read, a walk fails, or the
/// app block does not encode.
pub(crate) fn resolve(viewd: &Viewd, name: &[u8], ipc_buf: *mut u64) -> Result<IpcMessage, u64>
{
    let command = viewd.view().command(name).ok_or(viewd_errors::NOT_FOUND)?;
    resolve_entry(
        viewd,
        command.app,
        &command.entry,
        viewd_errors::SEAL_MISMATCH,
        ipc_buf,
    )
}

/// Resolve the entry `entry` of the app `identifier` of `viewd`'s view,
/// hidden or not: the reply as [`resolve`]'s.
///
/// # Errors
///
/// `NOT_FOUND` when the view holds no app `identifier`, its seal no entry
/// `entry`, or as [`resolve`]; `SEAL_MISMATCH` and `IO_ERROR` as
/// [`resolve`].
pub(crate) fn resolve_app(
    viewd: &Viewd,
    identifier: &[u8],
    entry: &[u8],
    ipc_buf: *mut u64,
) -> Result<IpcMessage, u64>
{
    let (index, _) = viewd
        .view()
        .app(identifier)
        .ok_or(viewd_errors::NOT_FOUND)?;
    resolve_entry(viewd, index, entry, viewd_errors::NOT_FOUND, ipc_buf)
}

/// The signed seal of the view's app at `index`, read from its store
/// directory, whose body's SHA-512 is the app's seal hash.
///
/// # Errors
///
/// `NOT_FOUND` when the view holds no such app; `IO_ERROR` when the seal
/// cannot be read; `SEAL_MISMATCH` when it does not split or its body's
/// hash is not the row's.
pub(crate) fn seal_object(viewd: &Viewd, index: usize) -> Result<Vec<u8>, u64>
{
    let app: &App = viewd
        .view()
        .apps()
        .get(index)
        .ok_or(viewd_errors::NOT_FOUND)?;
    let mut seal_path = viewd.app_directory(index).ok_or(viewd_errors::NOT_FOUND)?;
    seal_path.push(b'/');
    seal_path.extend_from_slice(store::SEAL.as_bytes());
    let seal_path = String::from_utf8(seal_path).map_err(|_| viewd_errors::NOT_FOUND)?;
    let object = std::fs::read(&seal_path).map_err(|_| viewd_errors::IO_ERROR)?;
    let signed = objsig::trailer::split(&object).map_err(|_| viewd_errors::SEAL_MISMATCH)?;
    if crypto::sha512(signed.body()) != app.seal_hash
    {
        return Err(viewd_errors::SEAL_MISMATCH);
    }
    Ok(object)
}

/// Resolve the entry `name` of the view's app at `index`, read from the
/// app's seal once its hash is checked: the reply as [`resolve`]'s, and
/// `absent` when the seal holds no entry `name`.
fn resolve_entry(
    viewd: &Viewd,
    index: usize,
    name: &[u8],
    absent: u64,
    ipc_buf: *mut u64,
) -> Result<IpcMessage, u64>
{
    let view = viewd.view();
    let app: &App = view.apps().get(index).ok_or(viewd_errors::NOT_FOUND)?;
    let object = seal_object(viewd, index)?;
    let signed = objsig::trailer::split(&object).map_err(|_| viewd_errors::SEAL_MISMATCH)?;
    let seal = Seal::parse(signed.body()).map_err(|_| viewd_errors::SEAL_MISMATCH)?;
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
    let directory_cap = directory(viewd, index, ipc_buf)?;
    let interpreter_cap = match interpreter.map(|index| directory(viewd, index, ipc_buf))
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
