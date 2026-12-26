// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/owners.rs

//! Owners (docs/filesystem-layout.md § Owners) as sessiond reports them at
//! start: each image profile's, derived at load (`profiles`), and the owner
//! registry (services/sessiond/docs/owner-registry.md), read once and kept, to
//! which the apply of a statement adds each new machine profile's owner
//! (`crate::machine`).

use std::io;

use sessiond_owners::{PATH, RECORD_SIZE, RECORDS_MAX, Registry};

use crate::profiles::Loaded;

/// The most bytes read of the registry's file: `RECORDS_MAX` records, and
/// [`crate::state::read`] reads one byte more, so a file past the bound reads
/// as one (`Damage::PastBound`).
const READ_MAX: usize = RECORDS_MAX * RECORD_SIZE;

/// Log the owner of each profile in `loaded`, several to a line
/// (`sessiond_owners::owner_lines`), then read the owner registry, log each
/// record that did not decode, and return it with the image profiles' owners
/// reserved. A registry that cannot be read, or beside which those owners
/// cannot be reserved, is `Registry::unreadable`, which gives no owner.
pub fn report(loaded: &Loaded) -> Registry
{
    let owners = loaded
        .records
        .iter()
        .map(|record| (record.name.as_str(), &record.owner));
    for line in sessiond_owners::owner_lines(owners)
    {
        std::os::seraph::log!("{line}");
    }
    let mut registry = match read()
    {
        Ok(None) =>
        {
            std::os::seraph::log!("owner registry absent");
            Registry::default()
        }
        Ok(Some(registry)) =>
        {
            std::os::seraph::log!(
                "owner registry read, records={} damaged={}",
                registry.records().len(),
                registry.damage().len()
            );
            for damaged in registry.damage()
            {
                std::os::seraph::log!(
                    warn: "owner registry record {} damaged: {:?}",
                    damaged.index,
                    damaged.damage
                );
            }
            registry
        }
        Err(e) =>
        {
            std::os::seraph::log!(warn: "owner registry not read: {:?}", e.kind());
            Registry::unreadable()
        }
    };
    let owners = loaded.records.iter().map(|record| record.owner);
    if registry.reserve(owners).is_err()
    {
        std::os::seraph::log!(
            error: "no memory to reserve the image profiles' owners: the owner registry gives no owner"
        );
        return Registry::unreadable();
    }
    registry
}

/// The registry its file at [`PATH`] holds; `None` when the file is
/// absent, the registry of no owner. The read is bounded
/// ([`crate::trust::bounded`]), so a filesystem that never answers leaves
/// the registry unread and holds sessiond's start no longer.
fn read() -> io::Result<Option<Registry>>
{
    let Some(bytes) = crate::trust::bounded(|| crate::state::read(PATH, READ_MAX))?
    else
    {
        return Ok(None);
    };
    let registry =
        Registry::read(&bytes).map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    Ok(Some(registry))
}
