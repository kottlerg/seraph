// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// runtime/ruststd/argv-env/src/lib.rs

//! Pure argv / env blob parsers, and the spawner's window fill, for the seraph std overlay.
//!
//! procmgr writes the argv and env blobs into a process's read-only argv/env
//! region, the pages after its `ProcessInfo` page, at spawn time: each is a
//! concatenation of NUL-terminated UTF-8 strings (env entries are
//! additionally `KEY=VALUE`). `std::sys::{args,env}::seraph` walk those
//! blobs, and `std::os::seraph::process::ArgvEnvCap` packs them on the
//! spawner's side. This crate owns the pure byte-slice work they use —
//! [`blob_span`] (where a blob lies, from its `ProcessInfo` fields),
//! [`fill_window`] (one chunk of the packed run),
//! [`next_field`] and [`prev_field`] (one NUL-terminated field, from the
//! front or the back), [`bounded_fields`] (the span of a declared field
//! count), [`split_key_value`] (a `KEY=VALUE` split on the first `=`), and
//! [`env_value`] (one key's value, which `_start` reads before the heap
//! exists), and [`working_dir`] (the rule a working directory's path in
//! the [`WORKING_DIR_KEY`] entry meets) —
//! so the
//! parse of spawner-supplied bytes is host-testable rather than entangled
//! with the overlay's `OsString` glue. The crate performs no I/O and
//! touches only `core` slice operations — see
//! [coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants).

#![cfg_attr(feature = "rustc-dep-of-std", feature(no_core))]
#![cfg_attr(
    feature = "rustc-dep-of-std",
    expect(
        internal_features,
        reason = "`no_core` is an internal feature, needed to build as a dependency of std"
    )
)]
#![cfg_attr(not(feature = "rustc-dep-of-std"), no_std)]
#![cfg_attr(feature = "rustc-dep-of-std", no_core)]

#[cfg(feature = "rustc-dep-of-std")]
extern crate rustc_std_workspace_core as core;

// Cargo records no source file of a `-Z build-std` unit, only the environment variables it
// reads: reading xtask's digest of the sources of every crate std depends on makes a change to
// any of them rebuild this unit (docs/build-system.md § Build Output: the Sysroot).
#[cfg(feature = "rustc-dep-of-std")]
const _: &str = core::env!("SERAPH_STD_DEPS_DIGEST");

#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

pub mod app;
pub mod dev;

/// Where a blob lies, from its `ProcessInfo` offset, length and count:
/// `(offset, len)` in bytes from the `ProcessInfo` page base, or `None` when
/// the fields describe no blob or one the argv/env region cannot hold.
///
/// `region_offset` is where the region begins (the page after `ProcessInfo`)
/// and `region_end` its largest end, both from the page base. A zero count,
/// zero length or zero offset is "none delivered"; an offset below the
/// region, a span past its end, or one that overflows is a bogus page, and
/// the caller reads no bytes for it rather than any outside the region.
#[must_use]
pub fn blob_span(
    offset: u64,
    bytes: u64,
    count: u64,
    region_offset: u64,
    region_end: u64,
) -> Option<(usize, usize)>
{
    if count == 0 || bytes == 0 || offset < region_offset
    {
        return None;
    }
    if offset.checked_add(bytes)? > region_end
    {
        return None;
    }
    Some((usize::try_from(offset).ok()?, usize::try_from(bytes).ok()?))
}

/// Fill `dst`, the window over bytes `base..base + dst.len()` of the
/// concatenated argv and env blobs a spawner packs into its argv/env cap,
/// with those bytes of `args` then `env`, and zeros past them.
///
/// The spawner writes its run through a window re-mapped per chunk, so each
/// call covers one chunk; a window that straddles the argv/env boundary, or
/// lies past both blobs, is filled across it.
pub fn fill_window(dst: &mut [u8], base: usize, args: &[u8], env: &[u8])
{
    // A window ending past `usize::MAX` lies past both blobs from there on,
    // so its end saturates.
    let end = base.saturating_add(dst.len());
    // Each range is clamped to its blob with `start <= end`, so `get` always
    // finds it.
    let args_part = args
        .get(base.min(args.len())..end.min(args.len()))
        .unwrap_or_default();
    let env_part = env
        .get(
            base.saturating_sub(args.len()).min(env.len())
                ..end.saturating_sub(args.len()).min(env.len()),
        )
        .unwrap_or_default();
    let (dst_args, rest) = dst.split_at_mut(args_part.len());
    dst_args.copy_from_slice(args_part);
    let (dst_env, tail) = rest.split_at_mut(env_part.len());
    dst_env.copy_from_slice(env_part);
    tail.fill(0);
}

/// Walk one NUL-terminated field of a blob starting at `cursor`. Returns the
/// field slice (exclusive of the NUL) and the cursor for the next field, or
/// None when `cursor` is at/past the end.
///
/// A field that runs to the end of the blob with no terminating NUL is still
/// returned in full; the next cursor then lands at/past the end, so the
/// following call returns None.
#[must_use]
pub fn next_field(blob: &[u8], cursor: usize) -> Option<(&[u8], usize)>
{
    let rest = blob.get(cursor..).filter(|rest| !rest.is_empty())?;
    let field = rest.split(|&b| b == 0).next()?;
    // `cursor + field.len()` is at most `blob.len()`.
    let end = cursor.saturating_add(field.len());
    Some((field, end.saturating_add(1)))
}

/// Walk one NUL-terminated field of a blob backwards from `end`, the
/// exclusive end of the part not yet consumed from the back, with `front` the
/// cursor a forward walk has reached. Returns the field slice (exclusive of
/// the NUL) and the new `end` (the field's first byte), or None when nothing
/// remains between `front` and `end`.
///
/// A NUL at `end - 1` terminates the returned field. A final field with no
/// terminating NUL is returned in full, as [`next_field`] returns it.
#[must_use]
pub fn prev_field(blob: &[u8], front: usize, end: usize) -> Option<(&[u8], usize)>
{
    let end = end.min(blob.len());
    let rest = blob.get(front..end).filter(|rest| !rest.is_empty())?;
    let body = rest.strip_suffix(&[0]).unwrap_or(rest);
    let field = body.rsplit(|&b| b == 0).next()?;
    // `field` is the tail of `body`, which starts at `front`.
    let start = front.saturating_add(body.len().saturating_sub(field.len()));
    Some((field, start))
}

/// Bound a blob to its first `count` fields, `count` being a spawner-supplied
/// field count and so wire input. Returns `(end, fields)`: the exclusive end
/// of those fields (clamped to the blob's length) and how many there are,
/// which is less than `count` when the blob holds fewer. The fields in
/// `blob[..end]` are exactly the first `fields` that [`next_field`] walks.
#[must_use]
pub fn bounded_fields(blob: &[u8], count: usize) -> (usize, usize)
{
    let mut end = 0;
    let mut fields = 0;
    while fields < count
    {
        let Some((_, next)) = next_field(blob, end)
        else
        {
            break;
        };
        end = next.min(blob.len());
        // `fields` is below `count`, so this cannot saturate.
        fields = fields.saturating_add(1);
    }
    (end, fields)
}

/// Split a `KEY=VALUE` entry on the FIRST `=`. None when there is no `=`.
///
/// Subsequent `=` bytes are part of the value, so `K=V=W` splits into
/// `("K", "V=W")`. An empty key (`=V`) or empty value (`K=`) is preserved as
/// an empty slice on the respective side.
#[must_use]
pub fn split_key_value(entry: &[u8]) -> Option<(&[u8], &[u8])>
{
    let mut halves = entry.splitn(2, |&b| b == b'=');
    let key = halves.next()?;
    let value = halves.next()?;
    Some((key, value))
}

/// The value of `key` among the first `count` entries of an env blob, or
/// None when no entry names it. When several do, the last wins, as it does
/// in the map `std::env` seeds from the same walk.
#[must_use]
pub fn env_value<'a>(blob: &'a [u8], count: usize, key: &[u8]) -> Option<&'a [u8]>
{
    let mut cursor = 0;
    let mut found = None;
    for _ in 0..count
    {
        let Some((entry, next)) = next_field(blob, cursor)
        else
        {
            break;
        };
        if let Some((k, v)) = split_key_value(entry)
            && k == key
        {
            found = Some(v);
        }
        cursor = next;
    }
    found
}

/// The env key of the working directory's path: a spawner names the
/// directory its child's cwd cap addresses in this entry, and `_start`
/// records it as the path `std::env::current_dir` reports.
pub const WORKING_DIR_KEY: &[u8] = b"PWD";

/// `value` as a working directory's path: UTF-8 and absolute (a leading
/// `/`), or None. A relative or non-UTF-8 path names no directory a reader
/// can resolve from the root, so neither side passes one.
#[must_use]
pub fn working_dir(value: &[u8]) -> Option<&str>
{
    let path = core::str::from_utf8(value).ok()?;
    path.starts_with('/').then_some(path)
}

#[cfg(test)]
mod tests
{
    use super::*;

    const REGION: u64 = 4096;
    const REGION_END: u64 = 1 << 30;

    // Defect guarded: a reader that slices a blob from fields that point
    // into the `ProcessInfo` struct, past the region, or around an
    // overflowing end, instead of reading it as absent.
    #[test]
    fn blob_span_accepts_only_spans_inside_the_region()
    {
        assert_eq!(
            blob_span(REGION, 9000, 3, REGION, REGION_END),
            Some((4096, 9000))
        );
        assert_eq!(
            blob_span(REGION_END - 8, 8, 1, REGION, REGION_END),
            Some((usize::try_from(REGION_END - 8).unwrap(), 8))
        );
        assert_eq!(blob_span(REGION_END - 8, 9, 1, REGION, REGION_END), None);
        assert_eq!(blob_span(REGION - 8, 8, 1, REGION, REGION_END), None);
        assert_eq!(blob_span(u64::MAX, 2, 1, REGION, REGION_END), None);
        assert_eq!(blob_span(REGION, 8, 0, REGION, REGION_END), None);
        assert_eq!(blob_span(REGION, 0, 1, REGION, REGION_END), None);
        assert_eq!(blob_span(0, 8, 1, REGION, REGION_END), None);
    }

    // Defect guarded: a window fill that drops or repeats the bytes at the
    // argv/env boundary or a chunk edge, or leaves a stale tail, so the run
    // procmgr copies differs from the blobs the spawner packed.
    #[test]
    fn windows_of_any_size_reassemble_the_blobs_and_zero_the_tail()
    {
        let args = b"one\0two\0";
        let env = b"K=v\0";
        let mut want = [0u8; 20];
        want[..8].copy_from_slice(args);
        want[8..12].copy_from_slice(env);
        for window in 1..=want.len()
        {
            let mut run = [0xAAu8; 20];
            for (i, chunk) in run.chunks_mut(window).enumerate()
            {
                fill_window(chunk, i * window, args, env);
            }
            assert_eq!(run, want, "window {window}");
        }
    }

    // The defect caught: a window whose end overflows `usize`, which wrapped
    // to a small end (or panicked) instead of reading as past both blobs.
    #[test]
    fn a_window_ending_past_usize_max_is_zero_filled()
    {
        let mut run = [0xAAu8; 4];
        fill_window(&mut run, usize::MAX - 1, b"one\0", b"K=v\0");
        assert_eq!(run, [0; 4]);
    }

    #[test]
    fn next_field_returns_none_on_empty_blob()
    {
        assert_eq!(next_field(b"", 0), None);
    }

    #[test]
    fn next_field_returns_whole_unterminated_field_then_none()
    {
        // A blob with no trailing NUL still yields its sole field in full,
        // and the next cursor (len + 1) lands past the end.
        let blob = b"solo";
        let (field, next) = next_field(blob, 0).expect("first field");
        assert_eq!(field, b"solo");
        assert_eq!(next, 5);
        assert_eq!(next_field(blob, next), None);
    }

    #[test]
    fn next_field_walks_two_fields_then_stops()
    {
        // Two NUL-terminated fields walk to the correct slices and cursors,
        // and a third call past the trailing NUL returns None.
        let blob = b"one\0two\0";
        let (first, c1) = next_field(blob, 0).expect("first field");
        assert_eq!(first, b"one");
        assert_eq!(c1, 4);
        let (second, c2) = next_field(blob, c1).expect("second field");
        assert_eq!(second, b"two");
        assert_eq!(c2, 8);
        assert_eq!(next_field(blob, c2), None);
    }

    #[test]
    fn next_field_returns_empty_slice_for_adjacent_nul()
    {
        // A leading NUL is an empty field; the cursor advances past it so
        // the following field is still reachable.
        let blob = b"\0tail\0";
        let (field, next) = next_field(blob, 0).expect("empty field");
        assert_eq!(field, b"");
        assert_eq!(next, 1);
        let (tail, _) = next_field(blob, next).expect("tail field");
        assert_eq!(tail, b"tail");
    }

    #[test]
    fn next_field_returns_unterminated_tail_after_a_terminated_field()
    {
        // The final field having no terminator must not be dropped: it is
        // returned through the end of the blob.
        let blob = b"head\0tail";
        let (_, c1) = next_field(blob, 0).expect("first field");
        let (tail, next) = next_field(blob, c1).expect("tail field");
        assert_eq!(tail, b"tail");
        assert_eq!(next, blob.len() + 1);
        assert_eq!(next_field(blob, next), None);
    }

    #[test]
    fn prev_field_walks_fields_from_the_back_then_stops()
    {
        // Each step returns the last remaining field and its start as the
        // new end; once the end reaches the front, the walk returns None.
        let blob = b"one\0two\0";
        let (last, end) = prev_field(blob, 0, blob.len()).expect("last field");
        assert_eq!(last, b"two");
        assert_eq!(end, 4);
        let (first, end) = prev_field(blob, 0, end).expect("first field");
        assert_eq!(first, b"one");
        assert_eq!(end, 0);
        assert_eq!(prev_field(blob, 0, end), None);
    }

    #[test]
    fn prev_field_returns_an_unterminated_tail_in_full()
    {
        let blob = b"head\0tail";
        let (tail, end) = prev_field(blob, 0, blob.len()).expect("tail field");
        assert_eq!(tail, b"tail");
        assert_eq!(end, 5);
    }

    #[test]
    fn prev_field_returns_empty_slice_for_adjacent_nul()
    {
        // A trailing empty field is returned as such, and the field before
        // it stays reachable.
        let blob = b"a\0\0";
        let (empty, end) = prev_field(blob, 0, blob.len()).expect("empty field");
        assert_eq!(empty, b"");
        assert_eq!(end, 2);
        let (a, _) = prev_field(blob, 0, end).expect("first field");
        assert_eq!(a, b"a");
    }

    #[test]
    fn prev_field_clamps_an_end_past_the_blob()
    {
        // An `end` beyond the blob reads as the blob's end rather than
        // slicing out of bounds.
        let blob = b"one\0two\0";
        let (last, end) = prev_field(blob, 0, blob.len() + 3).expect("last field");
        assert_eq!(last, b"two");
        assert_eq!(end, 4);
    }

    #[test]
    fn prev_field_and_next_field_consume_disjoint_fields()
    {
        // Walking from both ends yields every field exactly once: the
        // backward walk stops at the forward cursor, not at the blob start.
        let blob = b"a\0b\0c\0";
        let (a, front) = next_field(blob, 0).expect("front field");
        let (c, end) = prev_field(blob, front, blob.len()).expect("back field");
        let (b, end) = prev_field(blob, front, end).expect("middle field");
        assert_eq!((a, b, c), (&b"a"[..], &b"b"[..], &b"c"[..]));
        assert_eq!(prev_field(blob, front, end), None);
        assert_eq!(next_field(&blob[..end], front), None);
    }

    #[test]
    fn bounded_fields_finds_no_fields_in_an_empty_blob()
    {
        assert_eq!(bounded_fields(b"", 3), (0, 0));
    }

    #[test]
    fn bounded_fields_covers_every_field_for_an_exact_count()
    {
        let blob = b"a\0b\0c\0";
        assert_eq!(bounded_fields(blob, 3), (blob.len(), 3));
    }

    #[test]
    fn bounded_fields_shrinks_a_count_above_the_field_count()
    {
        // A declared count the blob cannot satisfy reports the fields it
        // holds, including an unterminated tail, clamped to the blob.
        let blob = b"a\0tail";
        assert_eq!(bounded_fields(blob, 5), (blob.len(), 2));
    }

    #[test]
    fn bounded_fields_ends_the_span_after_a_count_below_the_field_count()
    {
        // The back walk from the returned end then meets the front walk on
        // the same fields.
        let blob = b"a\0b\0c\0";
        let (end, fields) = bounded_fields(blob, 2);
        assert_eq!((end, fields), (4, 2));
        let (last, _) = prev_field(blob, 0, end).expect("last bounded field");
        assert_eq!(last, b"b");
    }

    #[test]
    fn split_key_value_splits_a_normal_entry()
    {
        let (k, v) = split_key_value(b"KEY=VAL").expect("split");
        assert_eq!(k, b"KEY");
        assert_eq!(v, b"VAL");
    }

    #[test]
    fn split_key_value_splits_on_the_first_equals_only()
    {
        // Embedded `=` bytes belong to the value, not the key.
        let (k, v) = split_key_value(b"K=V=W").expect("split");
        assert_eq!(k, b"K");
        assert_eq!(v, b"V=W");
    }

    #[test]
    fn split_key_value_returns_none_without_an_equals()
    {
        assert_eq!(split_key_value(b"NODELIM"), None);
    }

    #[test]
    fn split_key_value_preserves_an_empty_value()
    {
        let (k, v) = split_key_value(b"K=").expect("split");
        assert_eq!(k, b"K");
        assert_eq!(v, b"");
    }

    #[test]
    fn split_key_value_preserves_an_empty_key()
    {
        let (k, v) = split_key_value(b"=V").expect("split");
        assert_eq!(k, b"");
        assert_eq!(v, b"V");
    }

    #[test]
    fn env_value_finds_a_key_and_the_last_entry_wins()
    {
        let blob = b"A=1\0SERAPH_LOG=warn\0B\0SERAPH_LOG=debug\0";
        assert_eq!(env_value(blob, 4, b"SERAPH_LOG"), Some(&b"debug"[..]));
        assert_eq!(env_value(blob, 4, b"A"), Some(&b"1"[..]));
        assert_eq!(env_value(blob, 4, b"C"), None);
    }

    #[test]
    fn env_value_reads_only_the_declared_entries()
    {
        let blob = b"A=1\0SERAPH_LOG=warn\0";
        assert_eq!(env_value(blob, 1, b"SERAPH_LOG"), None);
        assert_eq!(env_value(blob, 9, b"SERAPH_LOG"), Some(&b"warn"[..]));
    }

    // Defect guarded: a working directory recorded from a relative or
    // non-UTF-8 `PWD`, which `current_dir` would report as a path no
    // walk from the root reaches, or an absolute one refused.
    #[test]
    fn a_working_dir_is_an_absolute_utf8_path()
    {
        assert_eq!(working_dir(b"/data/notes"), Some("/data/notes"));
        assert_eq!(working_dir(b"/"), Some("/"));
        assert_eq!(working_dir(b"data"), None);
        assert_eq!(working_dir(b""), None);
        assert_eq!(working_dir(b"/da\xffta"), None);
    }
}
