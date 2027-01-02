// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/fs_persist.rs

//! Filesystem changes across a reboot: the two phases of `cargo xtask test
//! fs-persist` (docs/testing.md § Filesystem changes across a reboot), which
//! boots one image twice. Only a run whose recipe selects them makes them
//! ([`super::all`]).
//!
//! The marker file ([`svctest_fixtures::persist::MARKER`]) tells the boots
//! apart. Without it, `fs_persist_verify` has nothing to check and
//! `fs_persist_write` writes the files of [`svctest_fixtures::persist`] on the
//! root and the data partition through `std::fs`, renames one, removes one, and
//! creates the marker last. With it, `fs_persist_verify` reads every file back
//! and requires each directory to hold no other, and `fs_persist_write` writes
//! nothing. The verify phase comes first, so it never reads what its own boot
//! wrote. Each logs its line of [`svctest_fixtures::persist`] only when it did
//! its work, which the case requires of the right boot.

use std::collections::BTreeSet;
use std::io::{Read, Write};

use svctest_fixtures::persist::{
    DIRS, Dir, File, INLINE, KEPT, MARKER, REMOVED, RENAMED, RENAMED_FROM, ROOT_DIR, VERIFIED,
    WRITTEN, held,
};

use crate::bootstrap::Caps;
use crate::runner::Phase;

/// The most bytes one `read` asks for of a file that is read inline
/// (`FS_READ`): std's bound on an inline read.
const INLINE_READ: usize = 504;

/// The bytes one `read` asks for of every other file, a page, which std reads
/// through a lent page (`FS_READ_MEMORY`).
const MEMORY_READ: usize = 4096;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "fs_persist_verify",
            run: verify_phase,
        },
        Phase {
            name: "fs_persist_write",
            run: write_phase,
        },
    ]
}

/// The path of the file named `name` in `dir`.
fn path(dir: Dir, name: &str) -> String
{
    format!("{}/{name}", dir.path)
}

/// Whether the previous boot left the marker.
fn marked() -> bool
{
    let marker = path(ROOT_DIR, MARKER.name);
    std::fs::exists(&marker).unwrap_or_else(|e| panic!("fs_persist: looking up {marker}: {e}"))
}

/// Create the file at `path` with `file`'s bytes, by one `write_all`.
fn create(path: &str, file: File)
{
    let mut bytes = vec![0u8; file.len];
    file.fill(0, &mut bytes);
    let mut out = std::fs::File::create_new(path)
        .unwrap_or_else(|e| panic!("fs_persist_write: creating {path}: {e}"));
    out.write_all(&bytes)
        .unwrap_or_else(|e| panic!("fs_persist_write: writing {path}: {e}"));
}

fn write_phase(_: &Caps)
{
    if marked()
    {
        std::os::seraph::log!("fs_persist_write: the previous boot's marker is present");
        return;
    }
    for dir in DIRS
    {
        std::fs::create_dir(dir.path)
            .unwrap_or_else(|e| panic!("fs_persist_write: creating {}: {e}", dir.path));
        for file in KEPT
        {
            if file == RENAMED
            {
                let from = path(dir, RENAMED_FROM);
                let to = path(dir, RENAMED.name);
                create(&from, file);
                std::fs::rename(&from, &to)
                    .unwrap_or_else(|e| panic!("fs_persist_write: renaming {from} to {to}: {e}"));
            }
            else
            {
                create(&path(dir, file.name), file);
            }
        }
        let removed = path(dir, REMOVED.name);
        create(&removed, REMOVED);
        std::fs::remove_file(&removed)
            .unwrap_or_else(|e| panic!("fs_persist_write: removing {removed}: {e}"));
    }
    create(&path(ROOT_DIR, MARKER.name), MARKER);
    std::os::seraph::log!("{WRITTEN}");
}

/// The bytes of the file at `path`, read at most `chunk` bytes a call.
fn read(path: &str, chunk: usize) -> Vec<u8>
{
    let mut from = std::fs::File::open(path)
        .unwrap_or_else(|e| panic!("fs_persist_verify: opening {path}: {e}"));
    let mut buf = vec![0u8; chunk];
    let mut bytes = Vec::new();
    loop
    {
        let n = from
            .read(&mut buf)
            .unwrap_or_else(|e| panic!("fs_persist_verify: reading {path}: {e}"));
        if n == 0
        {
            return bytes;
        }
        bytes.extend(buf.iter().take(n));
    }
}

fn verify_phase(_: &Caps)
{
    if !marked()
    {
        std::os::seraph::log!("fs_persist_verify: no marker, so no previous boot wrote");
        return;
    }
    for dir in DIRS
    {
        for file in held(dir)
        {
            let path = path(dir, file.name);
            let chunk = if file.len <= INLINE.len
            {
                INLINE_READ
            }
            else
            {
                MEMORY_READ
            };
            let bytes = read(&path, chunk);
            assert_eq!(
                file.first_difference(&bytes),
                None,
                "fs_persist_verify: {path} ({} bytes) differs from the {} bytes written, first at \
                 this offset",
                bytes.len(),
                file.len
            );
        }
        let names: BTreeSet<String> = std::fs::read_dir(dir.path)
            .unwrap_or_else(|e| panic!("fs_persist_verify: listing {}: {e}", dir.path))
            .map(|entry| {
                entry
                    .unwrap_or_else(|e| panic!("fs_persist_verify: listing {}: {e}", dir.path))
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        let want: BTreeSet<String> = held(dir).map(|file| file.name.to_owned()).collect();
        assert_eq!(
            names, want,
            "fs_persist_verify: the files of {}, the renamed file's old name and the removed file \
             gone",
            dir.path
        );
    }
    std::os::seraph::log!("{VERIFIED}");
}
