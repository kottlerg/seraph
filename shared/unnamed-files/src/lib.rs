// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/unnamed-files/src/lib.rs

//! What a service that reads a configuration directory by its signed index
//! reports of the files the directory holds and the index does not name
//! (docs/signing.md § Configuration).
//!
//! The filesystem driver that serves the directory gives the listing, and the
//! service does not trust it (docs/threat-model.md § IPC Handlers): it can name
//! entries without end, and each at the rate it likes. So a scan of the listing
//! ([`scan`]) reads at most [`MAX_DIR_ENTRIES`] entries, keeps at most
//! [`UNNAMED_KEPT`] of those the index does not name, and counts the others,
//! which bounds what the service holds and the lines it logs whatever the
//! driver answers. The time a listing takes is the caller's to bound, with one
//! deadline over the whole scan.

use std::io;

/// The entries of one listing a scan reads: 4096, as devmgr reads of a drivers
/// directory, far above any directory the build signs.
pub const MAX_DIR_ENTRIES: usize = 4096;

/// The entries the index does not name that a scan keeps, each reported on a
/// line of its own: 16. The rest are reported as a count.
pub const UNNAMED_KEPT: usize = 16;

/// The entries of a directory its index does not name.
#[derive(Debug, PartialEq, Eq)]
pub struct Unnamed<T>
{
    /// The first of them, in the listing's order, at most [`UNNAMED_KEPT`].
    pub kept: Vec<T>,
    /// How many more there were among the entries read: those past
    /// [`UNNAMED_KEPT`], those the heap had no room for, and those whose name is
    /// no valid name.
    pub more: usize,
    /// Whether the scan stopped at [`MAX_DIR_ENTRIES`], with the rest of the
    /// listing unread.
    pub cut: bool,
}

/// The entries of the listing `entries` for which `named` is false.
///
/// An entry the listing gives as `InvalidData`, one with a name that is no
/// valid name, is one the index does not name: `std::fs::ReadDir` goes on
/// after it.
///
/// # Errors
/// Any other error of the listing, which ends it.
pub fn scan<T>(
    entries: impl IntoIterator<Item = io::Result<T>>,
    named: impl Fn(&T) -> bool,
) -> io::Result<Unnamed<T>>
{
    let mut unnamed = Unnamed {
        kept: Vec::new(),
        more: 0,
        cut: false,
    };
    // The heap is asked once, for all of them.
    let room = unnamed.kept.try_reserve_exact(UNNAMED_KEPT).is_ok();
    let mut read = 0usize;
    for entry in entries
    {
        if read >= MAX_DIR_ENTRIES
        {
            unnamed.cut = true;
            break;
        }
        read = read.saturating_add(1);
        match entry
        {
            Ok(entry) if named(&entry) =>
            {}
            Ok(entry) if room && unnamed.kept.len() < UNNAMED_KEPT => unnamed.kept.push(entry),
            Ok(_) => unnamed.more = unnamed.more.saturating_add(1),
            Err(e) if e.kind() == io::ErrorKind::InvalidData =>
            {
                unnamed.more = unnamed.more.saturating_add(1);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(unnamed)
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A scan of `entries` against an index that names the even ones.
    fn scanned(
        entries: impl IntoIterator<Item = io::Result<usize>>,
    ) -> Result<Unnamed<usize>, io::ErrorKind>
    {
        scan(entries, |entry| entry.is_multiple_of(2)).map_err(|e| e.kind())
    }

    // Defect caught: a file the index does not name left out of the report, or
    // a named one in it.
    #[test]
    fn the_entries_the_index_does_not_name_are_kept_in_order()
    {
        assert_eq!(
            scanned((0..6).map(Ok)),
            Ok(Unnamed {
                kept: vec![1, 3, 5],
                more: 0,
                cut: false
            })
        );
    }

    // Defect caught: a driver that names entries without end fills its
    // reader's heap, holds it in the listing, or has it log a line for each.
    #[test]
    fn a_listing_without_end_is_read_and_kept_only_so_far()
    {
        let mut asked = 0;
        let endless = std::iter::repeat_with(|| {
            asked += 1;
            Ok(1)
        });
        assert_eq!(
            scanned(endless),
            Ok(Unnamed {
                kept: vec![1; UNNAMED_KEPT],
                more: MAX_DIR_ENTRIES - UNNAMED_KEPT,
                cut: true
            })
        );
        assert_eq!(asked, MAX_DIR_ENTRIES + 1);
    }

    // Defect caught: a directory of exactly the limit reported as cut.
    #[test]
    fn a_listing_of_the_limit_is_read_whole()
    {
        let named = std::iter::repeat_with(|| Ok(0)).take(MAX_DIR_ENTRIES);
        assert_eq!(
            scanned(named),
            Ok(Unnamed {
                kept: Vec::new(),
                more: 0,
                cut: false
            })
        );
    }

    // Defect caught: one entry with an invalid name hides every other file the
    // index does not name.
    #[test]
    fn an_invalid_name_is_counted_and_the_scan_goes_on()
    {
        let invalid = || Err(io::ErrorKind::InvalidData.into());
        assert_eq!(
            scanned([Ok(1), invalid(), Ok(3), invalid()]),
            Ok(Unnamed {
                kept: vec![1, 3],
                more: 2,
                cut: false
            })
        );
    }

    // Defect caught: a listing the driver failed taken as whole, so that it is
    // neither made again nor reported.
    #[test]
    fn a_listing_that_fails_fails_the_scan()
    {
        let slow = Err(io::ErrorKind::TimedOut.into());
        assert_eq!(scanned([Ok(1), slow]), Err(io::ErrorKind::TimedOut));
    }
}
