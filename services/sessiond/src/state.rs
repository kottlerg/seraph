// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/state.rs

//! sessiond's machine state (services/svcmgr/docs/service-definitions.md
//! § `state`): the owner registry (`sessiond_owners::PATH`) and the sequence
//! record (`sessiond_owners::sequence::PATH`), each one file read whole and
//! written whole in place.
//!
//! A write renames and removes nothing: fatfs's rename can end with two
//! names on one cluster chain, and a remove of either then frees the chain
//! the other still holds (services/fs/fat/docs/crash-safety.md § Write
//! ordering, § Orphan classes). It writes the whole file from offset 0 over
//! the old one, with no truncation, and syncs it, and each file is written
//! only so that an end at any point fatfs's write ordering allows leaves the
//! old file or the new one: the registry's new file is its old file with one
//! record after it, so every byte below the old size is written with itself
//! and the size, set last, takes the new record whole or not at all; the
//! sequence record is 32 bytes in the file's first sector, which holds its
//! old bytes or its new ones, never a mix. The registry's records are 256
//! bytes and the runtime writes a file in page-sized requests from offset 0,
//! so the new record lies within the last request, the one that extends the
//! file. A file created and ended before its first write is empty, which each
//! reader takes as absent. A write that fails part way can leave the new
//! record cut short, which the registry's reader takes as damage: the
//! recorded owners still stand, and no new owner is made until the file is
//! restored.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};

/// The bytes of the file at `path`, at most `max` and one byte more, so a
/// file past `max` reads longer than `max`; `None` when it is absent.
pub fn read(path: &str, max: usize) -> io::Result<Option<Vec<u8>>>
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

/// Write `bytes` over the file at `path` from its start, creating it when
/// it is absent, and sync it. `bytes` is the file's old bytes with more after
/// them, or as long as the file and within its first sector, as the module
/// states.
pub fn write(path: &str, bytes: &[u8]) -> io::Result<()>
{
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}
