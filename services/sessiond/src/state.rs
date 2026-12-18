// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/state.rs

//! sessiond's machine state (services/svcmgr/docs/service-definitions.md
//! § `state`): the owner registry (`sessiond_owners::PATH`) and the sequence
//! record (`sessiond_owners::sequence::PATH`), each one file read whole and
//! replaced whole.
//!
//! A rename onto a name that exists is refused (`FS_RENAME`'s `EXISTS`), so
//! a file is replaced in steps: the new bytes are written and synced under
//! the file's name with [`TMP_SUFFIX`], renamed to the name with
//! [`NEW_SUFFIX`], the file is removed, and the new one is renamed to its
//! name. A read takes the file, or the new one when the file is absent, and
//! never the one being written: a new one exists only by the rename of bytes
//! already synced, so an end at any step leaves it whole. A replacement first
//! renames such a new one to its name, so no step of it leaves neither file.

use std::fs::{self, File};
use std::io::{self, Read, Write};

/// The suffix of a file's replacement once it is written whole.
const NEW_SUFFIX: &str = ".new";

/// The suffix of a file's replacement while it is written, which no read
/// takes.
const TMP_SUFFIX: &str = ".tmp";

/// The name of the replacement of the file at `path`.
fn new_path(path: &str) -> io::Result<String>
{
    suffixed(path, NEW_SUFFIX)
}

/// `path` with `suffix` after it.
fn suffixed(path: &str, suffix: &str) -> io::Result<String>
{
    let mut name = String::new();
    name.try_reserve_exact(path.len().saturating_add(suffix.len()))
        .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    name.push_str(path);
    name.push_str(suffix);
    Ok(name)
}

/// The bytes of the file at `path`, or of its replacement when the file is
/// absent, at most `max` and one byte more, so a file past `max` reads
/// longer than `max`; `None` when neither is present.
pub fn read(path: &str, max: usize) -> io::Result<Option<Vec<u8>>>
{
    match read_one(path, max)?
    {
        Some(bytes) => Ok(Some(bytes)),
        None => read_one(&new_path(path)?, max),
    }
}

/// [`read`] of the one file at `path`.
fn read_one(path: &str, max: usize) -> io::Result<Option<Vec<u8>>>
{
    let file = match File::open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let bound = max.saturating_add(1);
    let len = usize::try_from(file.metadata()?.len()).map_or(bound, |len| len.min(bound));
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    file.take(u64::try_from(bound).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

/// Replace the file at `path` with `bytes`, as the module states.
pub fn replace(path: &str, bytes: &[u8]) -> io::Result<()>
{
    let new = new_path(path)?;
    let tmp = suffixed(path, TMP_SUFFIX)?;
    // Written whole and synced before any name a read takes changes; one an
    // earlier end left is never read, and is written over.
    remove(&tmp)?;
    {
        let mut file = File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    // A replacement an earlier end left alone is the file: give it its name
    // first, so the remove below never leaves neither.
    if !exists(path)? && exists(&new)?
    {
        fs::rename(&new, path)?;
    }
    remove(&new)?;
    fs::rename(&tmp, &new)?;
    remove(path)?;
    fs::rename(&new, path)
}

/// Whether a file is at `path`.
fn exists(path: &str) -> io::Result<bool>
{
    match fs::metadata(path)
    {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Remove the file at `path`, when one is there.
fn remove(path: &str) -> io::Result<()>
{
    match fs::remove_file(path)
    {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        Ok(()) | Err(_) => Ok(()),
    }
}
