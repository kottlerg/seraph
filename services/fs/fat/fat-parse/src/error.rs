// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/fat-parse/src/error.rs

//! The `fatfs` driver's error surface, and the fs protocol's answer to each
//! error (services/fs/docs/fs-driver-protocol.md, each label's errors).

use ipc::fs_errors;

/// Why a FAT operation of the driver failed. The dispatching thread answers it
/// with [`Self::fs_code`]; a directory walk's caller answers the namespace
/// protocol's own codes.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum FatError
{
    /// Block-device read or write failure, or cache-acquire failure.
    Io,
    /// The driver's own memory cannot hold a buffer the request needs: its
    /// heap cannot grow. A later request can outlive it, since every such
    /// buffer lives for one request.
    NoMemory,
    /// No free cluster, directory slot run, or short-name alias remains.
    NoSpace,
    /// A write would end past the largest size a FAT directory entry
    /// records (`u32::MAX` bytes).
    FileTooLarge,
    /// The target name already exists in the parent directory.
    Exists,
    /// FAT chain or directory entry violates an invariant we cannot
    /// recover from (e.g. cluster index past `total_clusters`).
    Corrupt,
}

impl FatError
{
    /// The `fs_errors` code an fs request that failed with `self` is
    /// answered: `OUT_OF_MEMORY` for the driver's own want of memory, which
    /// a later request can outlive, so a client tells it from a failed block
    /// access or a corrupt volume (`IO_ERROR`); `NO_SPACE` for a volume
    /// with no room and for a file that cannot grow past `u32::MAX` bytes;
    /// `EXISTS` for a name taken.
    #[must_use]
    pub const fn fs_code(self) -> u64
    {
        match self
        {
            // A corrupt structure, with no recovery state, is an I/O-level
            // failure to the client.
            Self::Io | Self::Corrupt => fs_errors::IO_ERROR,
            Self::NoMemory => fs_errors::OUT_OF_MEMORY,
            Self::NoSpace | Self::FileTooLarge => fs_errors::NO_SPACE,
            Self::Exists => fs_errors::EXISTS,
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn the_driver_s_own_want_of_memory_is_out_of_memory_not_an_io_error()
    {
        assert_eq!(FatError::NoMemory.fs_code(), fs_errors::OUT_OF_MEMORY);
    }

    #[test]
    fn a_failed_access_and_a_corrupt_volume_are_io_errors()
    {
        assert_eq!(FatError::Io.fs_code(), fs_errors::IO_ERROR);
        assert_eq!(FatError::Corrupt.fs_code(), fs_errors::IO_ERROR);
    }

    #[test]
    fn a_full_volume_and_a_file_at_its_largest_size_are_no_space()
    {
        assert_eq!(FatError::NoSpace.fs_code(), fs_errors::NO_SPACE);
        assert_eq!(FatError::FileTooLarge.fs_code(), fs_errors::NO_SPACE);
    }

    #[test]
    fn a_taken_name_is_exists()
    {
        assert_eq!(FatError::Exists.fs_code(), fs_errors::EXISTS);
    }
}
