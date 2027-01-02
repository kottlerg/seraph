// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/fixtures/src/persist.rs

//! The files the `fs-persist` case follows across a reboot (docs/testing.md
//! § Filesystem changes across a reboot): svctest's `fs_persist_write` phase
//! writes them in the first boot, xtask reads them from the image between the
//! boots, and svctest's `fs_persist_verify` phase reads them in the second.
//! The three take the names, lengths and bytes from here.

/// The partition of the boot disk that holds a [`Dir`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Partition
{
    /// The root partition, whose driver serves `/data/machine`.
    Root,
    /// The data partition, whose driver serves `/data/owners`.
    Data,
}

/// A directory the write phase creates and fills with [`KEPT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dir
{
    /// Its path in the running system.
    pub path: &'static str,
    /// The partition that holds it.
    pub partition: Partition,
    /// Its path from the root of that partition's volume.
    pub volume_path: &'static str,
}

/// The directory on the root partition, which also holds [`MARKER`].
pub const ROOT_DIR: Dir = Dir {
    path: "/data/machine/fs-persist",
    partition: Partition::Root,
    volume_path: "/data/machine/fs-persist",
};

/// The directory on the data partition.
pub const DATA_DIR: Dir = Dir {
    path: "/data/owners/svctest/fs-persist",
    partition: Partition::Data,
    volume_path: "/svctest/fs-persist",
};

/// The directories, one on each partition a filesystem driver writes.
pub const DIRS: [Dir; 2] = [ROOT_DIR, DATA_DIR];

/// A file of a [`Dir`], its bytes given by [`File::fill`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct File
{
    /// Its name.
    pub name: &'static str,
    /// Its length in bytes.
    pub len: usize,
    /// What sets its bytes apart from every other file's.
    seed: u32,
}

impl File
{
    /// Fill `buf` with the file's bytes from byte `offset` on. Each byte
    /// depends on the whole of its offset and on the file, so a cluster of
    /// another file, or of another place in this one, does not read as the
    /// right one.
    pub fn fill(&self, offset: usize, buf: &mut [u8])
    {
        for (i, byte) in buf.iter_mut().enumerate()
        {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the files are far shorter than 4 GiB"
            )]
            let at = offset.wrapping_add(i) as u32;
            let mixed = at
                .wrapping_add(self.seed.wrapping_mul(0x0100_0193))
                .wrapping_mul(0x9E37_79B1);
            let [high, ..] = (mixed ^ (mixed >> 15)).to_be_bytes();
            *byte = high;
        }
    }

    /// The offset of the first byte of `bytes` that is not the file's, or the
    /// shorter length when one ends before the other; `None` when `bytes` are
    /// the file's.
    #[must_use]
    pub fn first_difference(&self, bytes: &[u8]) -> Option<usize>
    {
        let differs = bytes
            .iter()
            .take(self.len)
            .enumerate()
            .position(|(at, got)| {
                let mut want = [0u8];
                self.fill(at, &mut want);
                want != [*got]
            });
        differs.or_else(|| (bytes.len() != self.len).then(|| bytes.len().min(self.len)))
    }
}

/// A file written by one `write` of at most 504 bytes, which std sends inline
/// (`FS_WRITE`) and reads back inline (`FS_READ`).
pub const INLINE: File = File {
    name: "inline.bin",
    len: 300,
    seed: 1,
};

/// A file written by one `write` above 504 bytes, which std sends as memory a
/// page at a time (`FS_WRITE_MEMORY`), over several clusters and ending inside
/// a page; read back a page at a time (`FS_READ_MEMORY`).
pub const MEMORY: File = File {
    name: "memory.bin",
    len: 70_001,
    seed: 2,
};

// Each file takes the path it is there for.
const _: () = assert!(INLINE.len <= 504 && MEMORY.len > 504);
const _: () = assert!(!MEMORY.len.is_multiple_of(4096));

/// A file created as [`RENAMED_FROM`] and renamed, to a name that takes
/// long-name entries.
pub const RENAMED: File = File {
    name: "renamed to a longer name.bin",
    len: 5_000,
    seed: 3,
};

/// The name [`RENAMED`] was created under, which must be gone.
pub const RENAMED_FROM: &str = "before.bin";

/// A file created, written and removed, which must be gone.
pub const REMOVED: File = File {
    name: "removed.bin",
    len: 9_000,
    seed: 4,
};

/// The files every [`Dir`] holds once the write phase is done, and with the
/// [`MARKER`] the only ones.
pub const KEPT: [File; 3] = [INLINE, MEMORY, RENAMED];

/// The file the write phase creates last, in [`ROOT_DIR`]: a boot that finds
/// it is the second.
pub const MARKER: File = File {
    name: "marker.bin",
    len: 16,
    seed: 5,
};

/// The files `dir` holds once the write phase is done.
pub fn held(dir: Dir) -> impl Iterator<Item = File>
{
    KEPT.into_iter().chain((dir == ROOT_DIR).then_some(MARKER))
}

/// The line the write phase logs once every change is made.
pub const WRITTEN: &str = "fs_persist_write: every file written";

/// The line the verify phase logs once every file has read back right.
pub const VERIFIED: &str = "fs_persist_verify: every file of the previous boot verified";

#[cfg(test)]
mod tests
{
    use super::*;

    fn bytes(file: File) -> Vec<u8>
    {
        let mut out = vec![0; file.len];
        file.fill(0, &mut out);
        out
    }

    // Defect caught: a pattern under which a sector read from another place of
    // the file, or from another file, passes as the right one.
    #[test]
    fn no_sector_of_a_file_equals_another_sector_of_any()
    {
        let mut seen = std::collections::HashSet::new();
        for file in [MEMORY, RENAMED, REMOVED]
        {
            for sector in bytes(file).as_chunks::<512>().0
            {
                assert!(seen.insert(*sector), "{}", file.name);
            }
        }
    }

    #[test]
    fn a_fill_at_an_offset_is_that_part_of_the_file()
    {
        let whole = bytes(MEMORY);
        let mut part = [0; 100];
        MEMORY.fill(4_090, &mut part);
        assert_eq!(part[..], whole[4_090..4_190]);
    }

    #[test]
    fn a_changed_short_or_long_file_differs_where_it_first_does()
    {
        let right = bytes(INLINE);
        assert_eq!(INLINE.first_difference(&right), None);
        let mut changed = right.clone();
        changed[299] ^= 1;
        assert_eq!(INLINE.first_difference(&changed), Some(299));
        assert_eq!(INLINE.first_difference(&right[..200]), Some(200));
        let mut long = right;
        long.push(0);
        assert_eq!(INLINE.first_difference(&long), Some(300));
        assert_eq!(INLINE.first_difference(&[]), Some(0));
    }

    #[test]
    fn the_root_directory_alone_holds_the_marker_and_none_a_gone_file()
    {
        assert!(held(ROOT_DIR).any(|file| file == MARKER));
        assert!(held(DATA_DIR).all(|file| file != MARKER));
        for dir in DIRS
        {
            assert!(held(dir).all(|file| file != REMOVED && file.name != RENAMED_FROM));
        }
    }
}
