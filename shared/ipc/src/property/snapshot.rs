// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/snapshot.rs

//! procmgr's snapshot object (`crate::procmgr_snapshot`), which a core writer or
//! a restorer reads: [`Header::decode`] and the entries after it.

use syscall_abi::PAGE_SIZE;

use super::{Input, MAX_INPUT, WORD, le64, same};
use crate::procmgr_snapshot::{
    CHECKPOINT_BYTES, Checkpoint, ENTRIES_MAX, ENTRY_BYTES, HEADER_BYTES, Header, IMAGE_HASH_BYTES,
    LAYOUT_VERSION, MAGIC, RegionEntry, Run, THREAD_HEAD_BYTES, ThreadRecord, checkpoint_offset,
    layout_pages, threads_offset,
};

/// The checks of the snapshot object's layout on `input`, its bytes read as an
/// object.
pub(super) fn holds(input: &Input<'_>)
{
    let bytes = input.bytes();
    layout_holds(input.label(), input.shape());
    header_holds(bytes);
    for at in (0..=bytes.len()).step_by(WORD)
    {
        checkpoint_holds(bytes, at);
        thread_holds(bytes, at);
        thread_round_trip_holds::<MAX_INPUT>(bytes, at);
    }
    for index in 0..=bytes.len() / ENTRY_BYTES
    {
        region_holds::<MAX_INPUT>(bytes, index);
        run_holds::<MAX_INPUT>(bytes, u64::from(input.shape_byte(1)), index);
    }
}

/// The header's flags: complete, image, checkpoint
/// (`services/procmgr/docs/ipc-interface.md` § Snapshot object layout).
const SNAPSHOT_FLAGS: u64 = 0b111;

/// The checkpoint flag.
const CHECKPOINT: u64 = 0b100;

/// A checkpoint's declarations: no debug, no core, private image.
const DECLARATIONS: u64 = 0b111;

/// The byte after the image's hash in the header.
const HASH_END: usize = 64 + IMAGE_HASH_BYTES;

/// Page size as a `u128`, for the layout's arithmetic.
const PAGE: u128 = PAGE_SIZE as u128;

/// The pages `bytes` take, by a shift rather than a division, which a bounded
/// proof checks much faster.
fn pages_of(bytes: u128) -> u128
{
    bytes.saturating_add(PAGE - 1) >> PAGE_SIZE.trailing_zeros()
}

/// A layout's size by its own reading, in bytes, of `entries` regions and
/// runs and `tail` bytes after them: the header, 32 bytes an entry, the tail.
fn layout_bytes(entries: u128, tail: u128) -> u128
{
    // An entry is 32 bytes, so the product is a shift; `entries` is at most
    // `2 * u64::MAX` here, so it cannot overflow.
    entries
        .checked_shl(ENTRY_BYTES.trailing_zeros())
        .unwrap_or(u128::MAX)
        .saturating_add(HEADER_BYTES as u128)
        .saturating_add(tail)
}

/// [`layout_pages`] counts the pages of a layout of `entries` entries and
/// `tail` bytes, refusing a byte count past `u64::MAX`; [`threads_offset`]
/// and [`checkpoint_offset`] place the thread records after the entries and
/// the checkpoint section after the records, refusing an offset past
/// `usize::MAX`.
pub(crate) fn layout_holds(entries: u64, tail: u64)
{
    let bytes = layout_bytes(entries.into(), tail.into());
    let pages = u64::try_from(bytes)
        .ok()
        .and_then(|_| u64::try_from(pages_of(bytes)).ok());
    assert_eq!(
        layout_pages(entries, tail),
        pages,
        "a layout's pages were miscounted"
    );
    assert_eq!(
        threads_offset(entries),
        usize::try_from(layout_bytes(entries.into(), 0)).ok(),
        "the thread records were misplaced"
    );
    assert_eq!(
        checkpoint_offset(entries, tail),
        usize::try_from(bytes).ok(),
        "the checkpoint section was misplaced"
    );
}

/// [`Header::decode`] reads the header's eight words from byte 0, the
/// image's hash at bytes 64..128 and three words after it; it refuses a header
/// not all in `bytes`, another magic or version, a flag past the three it
/// defines, a layout of no page or of more than [`ENTRIES_MAX`] entries, and a
/// header whose entries, thread records and checkpoint section do not fit its
/// layout pages; [`Header::encode`] writes a header it takes to the same bytes.
pub(crate) fn header_holds(bytes: &[u8])
{
    let got = Header::decode(bytes);
    let w = |at: usize| le64(bytes, at).unwrap_or(0);
    let flags = w(16);
    let section = if flags & CHECKPOINT == 0
    {
        0
    }
    else
    {
        CHECKPOINT_BYTES as u128
    };
    let entries = u128::from(w(40)).saturating_add(u128::from(w(48)));
    let tail = u128::from(w(HASH_END.saturating_add(16))).saturating_add(section);
    let need = layout_bytes(entries, tail);
    let taken = bytes.len() >= HEADER_BYTES
        && w(0) == MAGIC
        && w(8) == LAYOUT_VERSION
        && flags & !SNAPSHOT_FLAGS == 0
        && w(24) != 0
        && entries <= u128::from(ENTRIES_MAX)
        && need <= u128::from(u64::MAX)
        && pages_of(need) <= u128::from(w(24));
    let Some(header) = got
    else
    {
        assert!(!taken, "a well-formed snapshot header was refused");
        return;
    };
    assert!(taken, "an ill-formed snapshot header was taken");
    let mut out = [0u8; HEADER_BYTES];
    assert!(
        header.encode(&mut out).is_some(),
        "a header did not fit its own size"
    );
    assert_eq!(
        Some(&out[..]),
        bytes.get(..HEADER_BYTES),
        "a header does not re-encode to itself"
    );
}

/// [`Checkpoint::decode`] reads a section of thirteen words and the image's
/// hash at byte `at`, refusing one not all in `bytes` and declarations past
/// the three defined; [`Checkpoint::encode`] writes a section it takes to the
/// same bytes.
pub(crate) fn checkpoint_holds(bytes: &[u8], at: usize)
{
    let got = Checkpoint::decode(bytes, at);
    let section = bytes
        .get(at..)
        .and_then(|rest| rest.get(..CHECKPOINT_BYTES));
    let taken = section.is_some_and(|s| le64(s, 11 * WORD).is_some_and(|d| d & !DECLARATIONS == 0));
    let Some(checkpoint) = got
    else
    {
        assert!(!taken, "a well-formed checkpoint section was refused");
        return;
    };
    assert!(taken, "an ill-formed checkpoint section was taken");
    let mut out = [0u8; CHECKPOINT_BYTES];
    assert!(
        checkpoint.encode(&mut out, 0).is_some(),
        "a section did not fit its own size"
    );
    assert_eq!(
        Some(&out[..]),
        section,
        "a checkpoint section does not re-encode to itself"
    );
}

/// The 32 bytes of entry `index` of the layout `bytes`, from byte
/// `HEADER_BYTES + 32 * index`.
fn entry_in(bytes: &[u8], index: Option<usize>) -> Option<&[u8]>
{
    let off = index?.checked_mul(ENTRY_BYTES)?.checked_add(HEADER_BYTES)?;
    bytes.get(off..)?.get(..ENTRY_BYTES)
}

/// The four words of an entry's bytes.
fn entry_words(entry: &[u8]) -> [u64; 4]
{
    [0, WORD, 2 * WORD, 3 * WORD].map(|at| le64(entry, at).unwrap_or(0))
}

/// [`RegionEntry::decode`] reads region `index` as the four words of entry
/// `index`, refusing an entry not all in `bytes`; [`RegionEntry::encode`]
/// writes what it takes to the same bytes, into a buffer of `N` bytes, at
/// least `bytes.len()`.
pub(crate) fn region_holds<const N: usize>(bytes: &[u8], index: usize)
{
    let mut out = [0u8; N];
    let out = out.get_mut(..bytes.len()).unwrap_or_default();
    let region = entry_in(bytes, Some(index));
    let Some(got) = RegionEntry::decode(bytes, index)
    else
    {
        assert!(region.is_none(), "a region entry was refused");
        return;
    };
    assert!(region.is_some(), "a region entry past the layout was taken");
    let entry = region.unwrap_or_default();
    assert_eq!(
        [got.va, got.pages, got.flags, got.first_page],
        entry_words(entry),
        "a region entry was misread"
    );
    assert!(
        got.encode(out, index).is_some(),
        "a region entry did not fit its place"
    );
    assert_eq!(
        entry_in(out, Some(index)),
        region,
        "a region entry does not round-trip"
    );
}

/// [`Run::decode`] reads run `index` after `regions` regions as the four
/// words of entry `regions + index`, refusing an entry not all in `bytes`;
/// [`Run::encode`] writes what it takes to the same bytes, into a buffer of
/// `N` bytes, at least `bytes.len()`.
pub(crate) fn run_holds<const N: usize>(bytes: &[u8], regions: u64, index: usize)
{
    let mut out = [0u8; N];
    let out = out.get_mut(..bytes.len()).unwrap_or_default();
    let at = usize::try_from(regions)
        .ok()
        .and_then(|r| r.checked_add(index));
    let run = entry_in(bytes, at);
    let Some(got) = Run::decode(bytes, regions, index)
    else
    {
        assert!(run.is_none(), "a run entry was refused");
        return;
    };
    assert!(run.is_some(), "a run entry past the layout was taken");
    let entry = run.unwrap_or_default();
    assert_eq!(
        [got.va, got.pages, got.flags, got.object_page],
        entry_words(entry),
        "a run entry was misread"
    );
    assert!(
        got.encode(out, regions, index).is_some(),
        "a run entry did not fit its place"
    );
    assert_eq!(entry_in(out, at), run, "a run entry does not round-trip");
}

/// [`ThreadRecord::decode`] reads the record at byte `at`: its four head
/// words (the index, the state, and the register file's and the extended
/// state's byte lengths), the register file after the head, and the extended
/// state after the register file padded to 8; it refuses a record not all in
/// `bytes` with its padding, and returns the byte after the padded extended
/// state.
pub(crate) fn thread_holds(bytes: &[u8], at: usize)
{
    let got = ThreadRecord::decode(bytes, at);
    let w = |i: usize| {
        i.checked_mul(WORD)
            .and_then(|off| at.checked_add(off))
            .and_then(|off| le64(bytes, off))
    };
    let place = || -> Option<[usize; 5]> {
        let regs = usize::try_from(w(2)?).ok()?;
        let ext = usize::try_from(w(3)?).ok()?;
        let regs_at = at.checked_add(THREAD_HEAD_BYTES)?;
        let ext_at = regs_at.checked_add(regs.checked_next_multiple_of(WORD)?)?;
        let end = ext_at.checked_add(ext.checked_next_multiple_of(WORD)?)?;
        (end <= bytes.len()).then_some([regs_at, regs, ext_at, ext, end])
    };
    let Some([regs_at, regs, ext_at, ext, end]) = place()
    else
    {
        assert!(got.is_none(), "an ill-formed thread record was taken");
        return;
    };
    assert!(got.is_some(), "a well-formed thread record was refused");
    let Some((record, next)) = got
    else
    {
        return;
    };
    assert_eq!(next, end, "a thread record's end was misplaced");
    assert_eq!(
        (Some(record.index), Some(record.state)),
        (w(0), w(1)),
        "a thread record's head was misread"
    );
    assert!(
        bytes
            .get(regs_at..)
            .and_then(|r| r.get(..regs))
            .is_some_and(|r| same(record.regs, r)),
        "a thread's register file was misread"
    );
    assert!(
        bytes
            .get(ext_at..)
            .and_then(|r| r.get(..ext))
            .is_some_and(|r| same(record.ext, r)),
        "a thread's extended state was misread"
    );
}

/// A thread record [`ThreadRecord::decode`] takes at byte `at`, which
/// [`thread_holds`] holds to its contract, [`ThreadRecord::encode`] writes
/// to the same head and bytes, its padding zeroed, ending at the same byte,
/// into a buffer of `N` bytes, at least `bytes.len()`.
pub(crate) fn thread_round_trip_holds<const N: usize>(bytes: &[u8], at: usize)
{
    let Some((record, end)) = ThreadRecord::decode(bytes, at)
    else
    {
        return;
    };
    let place = || -> Option<[usize; 2]> {
        let regs_at = at.checked_add(THREAD_HEAD_BYTES)?;
        let ext_at = regs_at.checked_add(record.regs.len().checked_next_multiple_of(WORD)?)?;
        Some([regs_at, ext_at])
    };
    let Some([regs_at, ext_at]) = place()
    else
    {
        return;
    };
    let mut out = [0xA5u8; N];
    let out = out.get_mut(..bytes.len()).unwrap_or_default();
    assert_eq!(
        record.encode(out, at),
        Some(end),
        "a thread record re-encoded to another end"
    );
    assert_eq!(
        out.get(at..regs_at),
        bytes.get(at..regs_at),
        "a thread record's head does not round-trip"
    );
    assert_eq!(
        out.get(regs_at..).and_then(|r| r.get(..record.regs.len())),
        Some(record.regs),
        "a register file does not round-trip"
    );
    assert_eq!(
        out.get(ext_at..).and_then(|r| r.get(..record.ext.len())),
        Some(record.ext),
        "an extended state does not round-trip"
    );
    for (from, to) in [
        (regs_at.saturating_add(record.regs.len()), ext_at),
        (ext_at.saturating_add(record.ext.len()), end),
    ]
    {
        assert!(
            out.get(from..to)
                .is_some_and(|pad| pad.iter().all(|&b| b == 0)),
            "a thread record's padding was not zeroed"
        );
    }
}

#[cfg(test)]
mod tests
{
    use super::super::seeds::fuzz_inputs;
    use crate::procmgr_snapshot::Header;

    // Defect caught: seeds that no longer reach a snapshot header (a changed
    // format leaves each refused at its first check), so the search starts
    // from no input past that refusal.
    #[test]
    fn the_seeds_reach_a_snapshot_header()
    {
        assert!(
            fuzz_inputs(&["seeds"])
                .iter()
                .any(|i| Header::decode(i).is_some())
        );
    }
}
