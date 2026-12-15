// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/owners.rs

//! Owners (docs/filesystem-layout.md § Owners) as sessiond reports them at
//! start: each image profile's, derived at load (`profiles`), and the owner
//! registry (services/sessiond/docs/owner-registry.md), read once for its
//! damage.
//!
//! The registry records machine-profile and space owners. sessiond loads
//! neither yet, so it finds and makes no recorded owner and does not keep
//! the registry past this report (design intent; not yet implemented, #2156).

use std::fs::File;
use std::io::{self, Read};

use sessiond_owners::{PATH, RECORD_SIZE, RECORDS_MAX, Registry};

use crate::profiles::Loaded;

/// The most bytes read of the registry's file: `RECORDS_MAX` records and one
/// byte more, so a file past the bound reads as one (`Damage::PastBound`).
const READ_MAX: usize = RECORDS_MAX * RECORD_SIZE + 1;

/// Log the owner of each profile in `loaded`, then read the owner registry
/// and log each record that did not decode.
pub fn report(loaded: &Loaded)
{
    for record in &loaded.records
    {
        let hex = record.owner.hex();
        std::os::seraph::log!(
            "profile {} owned by {}",
            record.name,
            std::str::from_utf8(&hex).unwrap_or_default()
        );
    }
    match read()
    {
        Ok(None) => std::os::seraph::log!("owner registry absent"),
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
        }
        Err(e) => std::os::seraph::log!(warn: "owner registry not read: {:?}", e.kind()),
    }
}

/// The registry its file at [`PATH`] holds, read up to [`READ_MAX`] bytes;
/// `None` when the file is absent, the registry of no owner.
fn read() -> io::Result<Option<Registry>>
{
    let file = match File::open(PATH)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let len = usize::try_from(file.metadata()?.len()).map_or(READ_MAX, |len| len.min(READ_MAX));
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    file.take(u64::try_from(READ_MAX).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)?;
    let registry =
        Registry::read(&bytes).map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    Ok(Some(registry))
}
