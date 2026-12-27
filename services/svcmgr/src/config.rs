// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/src/config.rs

//! Configuration read through its directory's signed index
//! (docs/signing.md § Configuration): svcmgr reads a configuration
//! directory's `index` and each file the index names through procmgr's
//! verified read in the configuration role (`std::os::seraph::read_verified`),
//! refuses a body whose SHA-512 is not the one its index line holds, parses
//! only the bodies it accepts, and reports, without reading them, the files of
//! the directory the index does not name, within the bounds of
//! `svcmgr_defs::unnamed`. A file the index names but the directory lacks,
//! that procmgr refuses, or whose body does not match its line, is reported by
//! the caller, which passes it over.
//!
//! Every report of a file or an index of a configuration directory that
//! svcmgr does not apply, here and in the callers (`definitions::reconcile`,
//! `classes`), is a line at warn naming its install path, a pass that applies
//! no file of the directory, and the files a report counts without naming
//! them, are reported naming the directory, and no other line
//! at warn or a more severe level names a path of such a directory:
//! `cargo xtask run --runs` fails a boot on such a line
//! (`xtask/src/commands/run/classified.rs` `config_refusal`), so the level and
//! the path are fixed parts of these lines.

use std::fs;
use std::io;
use std::os::seraph::fs::DirEntryExt;
use std::os::seraph::{VerifiedData, VerifiedRole, namespace_lookup_file, read_verified};

use objsig::{INDEX_NAME, Index};
use svcmgr_defs::file_ops::retried;
use svcmgr_defs::unnamed::{MAX_DIR_ENTRIES, scan};

use crate::bounded_file;

/// A configuration directory whose index procmgr verified.
pub struct IndexedDir
{
    /// The directory's install path.
    dir: &'static str,
    /// The index's verified body, which [`Index::parse`] accepted.
    index: VerifiedData,
}

impl IndexedDir
{
    /// Read the index of `dir` through procmgr's verified read under
    /// `<dir>/index`, in the configuration role, and check that it parses.
    ///
    /// # Errors
    /// `NotFound` when the directory holds no index; `InvalidData` when
    /// procmgr refuses it or it does not parse as an index; `OutOfMemory`
    /// when its path or its copy cannot be had; the errors of the lookup and
    /// of `read_verified` otherwise.
    pub fn open(dir: &'static str) -> io::Result<Self>
    {
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        let index_name = std::str::from_utf8(INDEX_NAME).map_err(|_| invalid())?;
        let index = read(dir, index_name)?;
        Index::parse(index.bytes()).map_err(|_| invalid())?;
        Ok(Self { dir, index })
    }

    /// The directory's install path.
    pub const fn dir(&self) -> &'static str
    {
        self.dir
    }

    /// The names the index holds, in its order (byte order).
    pub fn names(&self) -> impl Iterator<Item = &str>
    {
        // Parsed in `open`, so this parse succeeds and every name, a
        // canonical component, is UTF-8.
        Index::parse(self.index.bytes())
            .into_iter()
            .flat_map(Index::names)
            .filter_map(|name| std::str::from_utf8(name).ok())
    }

    /// Read the file `name` of the directory through procmgr's verified
    /// read, in the configuration role, under its install path, and accept
    /// its body only when its SHA-512, which procmgr's verification checked
    /// (`VerifiedData::body_digest`), is the one the index holds for `name`:
    /// a validly signed body other than the one the index was signed with (an
    /// older signed copy) is refused, and logged.
    ///
    /// # Errors
    /// As [`Self::open`]'s read of the index: `NotFound` for a file the
    /// directory lacks, `InvalidData` for one procmgr refuses, one the index
    /// does not name, or one whose body does not match its line.
    pub fn read(&self, name: &str) -> io::Result<VerifiedData>
    {
        let data = read(self.dir, name)?;
        // Parsed in `open`, so this parse succeeds.
        let matches = Index::parse(self.index.bytes())
            .is_ok_and(|index| index.matches_digest(name.as_bytes(), data.body_digest()));
        if !matches
        {
            std::os::seraph::log!(
                warn: "{}/{name}: body does not match the signed index",
                self.dir
            );
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        Ok(data)
    }

    /// Log the files of the directory that are neither the index nor named by
    /// it, which are not read: a line for each of the first
    /// `svcmgr_defs::unnamed::UNNAMED_KEPT`, and one with the count of the
    /// others. A listing cut at [`MAX_DIR_ENTRIES`], and a directory that
    /// cannot be listed, are logged once.
    pub fn report_unnamed(&self)
    {
        let Ok(index) = Index::parse(self.index.bytes())
        else
        {
            return;
        };
        // The scan runs under the listing's bound, so a driver that names
        // entries slowly holds svcmgr no longer than that.
        let scanned = bounded_file::persisted(|| {
            scan(fs::read_dir(self.dir)?, |entry| {
                let name = entry.file_name_ref().as_encoded_bytes();
                name == INDEX_NAME || index.contains(name)
            })
        });
        let unnamed = match scanned
        {
            Ok(unnamed) => unnamed,
            Err(e) =>
            {
                std::os::seraph::log!(warn: "cannot list {}: {:?}", self.dir, e.kind());
                return;
            }
        };
        for entry in &unnamed.kept
        {
            std::os::seraph::log!(
                warn: "{}/{}: not named by the index",
                self.dir,
                String::from_utf8_lossy(entry.file_name_ref().as_encoded_bytes())
            );
        }
        if unnamed.more != 0
        {
            std::os::seraph::log!(
                warn: "{}: {} more entries not named by the index",
                self.dir,
                unnamed.more
            );
        }
        if unnamed.cut
        {
            std::os::seraph::log!(
                warn: "{}: only its first {MAX_DIR_ENTRIES} entries listed",
                self.dir
            );
        }
    }
}

/// `<dir>/<name>`, read through procmgr's verified read in the
/// configuration role under that install path, and read again while a file
/// server is slow or fails the read, a bounded number of times
/// (`svcmgr_defs::file_ops::retried`): nothing reads it later.
fn read(dir: &str, name: &str) -> io::Result<VerifiedData>
{
    let mut path = String::new();
    path.try_reserve_exact(dir.len().saturating_add(1).saturating_add(name.len()))
        .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    path.push_str(dir);
    path.push('/');
    path.push_str(name);
    // The walk and the read are tried together, since a read spends the walk's
    // capability. procmgr bounds the read itself, on its own deadline.
    retried(|| {
        let (cap, size) =
            bounded_file::once(|| namespace_lookup_file(std::os::seraph::root_dir_cap(), &path))?;
        read_verified(cap, size, &path, VerifiedRole::Configuration)
    })
}
