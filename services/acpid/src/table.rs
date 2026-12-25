// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/acpid/src/table.rs

//! Where a table devmgr serves (`QUERY_ACPI_TABLE`) sits in a read-only
//! mapping of the region its Memory capability covers, and the private copy
//! acpid parses: another holder of the region's memory may write it while
//! acpid reads it (docs/coding-standards.md § Peer-Writable Memory).

use shmem::PeerMemory;

use crate::events::SDT_HDR_LEN;

/// The page size of every mapping.
const PAGE_SIZE: u64 = 0x1000;

/// The mapping of a served table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window
{
    /// The pages to map, from the page holding the region's base.
    pub pages: u64,
    /// The offset of the table's first byte in the mapping.
    pub offset: u64,
    /// The bytes mapped from the table's first byte to the mapping's end.
    pub len: u64,
}

/// The mapping of the region `[region_base, region_base + region_size)`
/// that holds a table at `table_phys`: from the page holding the region's
/// base to the end of the region's last page, at least one page. `None`
/// when the arithmetic overflows or the table does not start inside the
/// mapping.
#[must_use]
pub fn window(region_base: u64, region_size: u64, table_phys: u64) -> Option<Window>
{
    let start = region_base.saturating_sub(region_base % PAGE_SIZE);
    let pages = (region_base % PAGE_SIZE)
        .checked_add(region_size)?
        .div_ceil(PAGE_SIZE)
        .max(1);
    let mapped = pages.checked_mul(PAGE_SIZE)?;
    let offset = table_phys.checked_sub(start)?;
    let len = mapped.checked_sub(offset).filter(|&l| l > 0)?;
    Some(Window { pages, offset, len })
}

/// Offset of an ACPI table header's 4-byte length field, which counts the
/// whole table, header included.
const LENGTH_FIELD: usize = 4;

/// A private copy of the table at the start of `mapped`, each byte read once:
/// the header, then as many bytes after it as the copied header's length field
/// gives, up to the end of `mapped`. The length field in the copy is the one
/// the copy was sized by, so a reader that checks it against the copy's length
/// refuses a table that runs past its region, whatever is written meanwhile. A
/// table whose length field is below its header's size gives its header alone,
/// and a span shorter than a header what it holds. `None` when there is no
/// memory for the copy.
#[must_use]
pub fn copy(mapped: &PeerMemory<'_>) -> Option<Vec<u8>>
{
    copy_from(mapped.len(), |at, dst| mapped.read(at, dst).ok())
}

/// [`copy`] from a span of `span` bytes, which `read` copies out of: from an
/// offset, as many bytes as its buffer holds, or `None` past the span.
fn copy_from(span: usize, mut read: impl FnMut(usize, &mut [u8]) -> Option<()>) -> Option<Vec<u8>>
{
    let header = SDT_HDR_LEN.min(span);
    let mut table = Vec::new();
    table.try_reserve_exact(header).ok()?;
    table.resize(header, 0);
    read(0, &mut table)?;
    let claimed = table
        .get(LENGTH_FIELD..LENGTH_FIELD.saturating_add(4))
        .and_then(|field| field.try_into().ok())
        .map_or(0, u32::from_le_bytes);
    let len = usize::try_from(claimed)
        .unwrap_or(usize::MAX)
        .clamp(header, span);
    table.try_reserve_exact(len.saturating_sub(header)).ok()?;
    table.resize(len, 0);
    read(header, table.get_mut(header..)?)?;
    Some(table)
}

#[cfg(test)]
mod tests
{
    use core::sync::atomic::AtomicU8;

    use super::*;

    /// A table of `len` bytes whose length field holds `claimed`, each other
    /// byte its offset.
    fn table(len: usize, claimed: u32) -> Vec<u8>
    {
        let mut bytes: Vec<u8> = (0..len).map(|i| i.to_le_bytes()[0]).collect();
        if let Some(field) = bytes.get_mut(LENGTH_FIELD..LENGTH_FIELD + 4)
        {
            field.copy_from_slice(&claimed.to_le_bytes());
        }
        bytes
    }

    /// [`copy`] of `bytes` as mapped memory.
    fn copied(bytes: &[u8]) -> Vec<u8>
    {
        let atomics: Vec<AtomicU8> = bytes.iter().map(|b| AtomicU8::new(*b)).collect();
        // SAFETY: nothing writes `atomics` while the value lives.
        copy(&unsafe { PeerMemory::from_atomics(&atomics) }).unwrap()
    }

    // Defect caught: the bytes after the table copied with it, or the table
    // cut, or a length past the region followed past it.
    #[test]
    fn a_copy_holds_the_table_its_header_gives_up_to_the_region_end()
    {
        let bytes = table(200, 120);
        assert_eq!(copied(&bytes), bytes[..120]);
        let long = table(200, 201);
        assert_eq!(copied(&long), long);
        let wild = table(200, u32::MAX);
        assert_eq!(copied(&wild), wild);
        // A length below the header's, and a span below it.
        let short = table(200, 35);
        assert_eq!(copied(&short), short[..SDT_HDR_LEN]);
        let cut = table(20, 200);
        assert_eq!(copied(&cut), cut);
        let bare = table(3, 0);
        assert_eq!(copied(&bare), bare);
    }

    // Defect caught: the length field, or any other byte, read again after the
    // copy was sized by it, so the copy's own field names bytes the copy does
    // not hold though the region holds them.
    #[test]
    fn a_length_rewritten_during_the_copy_is_the_one_the_copy_holds()
    {
        const SPAN: usize = 200;
        for first in [36, 64, 200]
        {
            for next in [0, 40, 180, u32::MAX]
            {
                let mut region = table(SPAN, first);
                let mut reads = [0u32; SPAN];
                let copy = copy_from(SPAN, |at, dst| {
                    let end = at + dst.len();
                    dst.copy_from_slice(region.get(at..end)?);
                    reads[at..end].iter_mut().for_each(|n| *n += 1);
                    region = table(SPAN, next);
                    Some(())
                })
                .unwrap();
                let len = first as usize;
                assert_eq!(copy, table(SPAN, first)[..len], "{first} then {next}");
                assert!(reads[..len].iter().all(|n| *n == 1));
                assert!(reads[len..].iter().all(|n| *n == 0));
            }
        }
    }

    #[test]
    fn a_table_inside_an_unaligned_region_maps_from_the_region_page_to_its_end()
    {
        // Region 0x7FE1_2340 + 0x2000 spans three pages from 0x7FE1_2000.
        assert_eq!(
            window(0x7FE1_2340, 0x2000, 0x7FE1_3000),
            Some(Window {
                pages: 3,
                offset: 0x1000,
                len: 0x2000
            })
        );
        // An empty region still maps its page.
        assert_eq!(
            window(0x1000, 0, 0x1010).map(|w| (w.pages, w.len)),
            Some((1, 0xFF0))
        );
    }

    #[test]
    fn a_table_outside_the_mapping_or_an_overflowing_region_has_no_window()
    {
        assert_eq!(window(0x2000, 0x1000, 0x1FFF), None);
        assert_eq!(window(0x2000, 0x1000, 0x3000), None);
        assert_eq!(window(0x2001, u64::MAX, 0x2001), None);
    }
}
