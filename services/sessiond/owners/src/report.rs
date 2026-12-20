// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/owners/src/report.rs

//! The log lines by which sessiond reports its image profiles' owners at
//! start, several profiles to a line, so a service of many profiles spends few
//! of the entries logd retains of one sender on them
//! (services/logd/README.md, the per-slot bound of logd's history).

use alloc::string::String;
use alloc::vec::Vec;

use crate::OwnerId;

/// What each line of [`owner_lines`] starts with.
pub const OWNER_LINE_PREFIX: &str = "image profile owners: ";

/// The most bytes [`owner_lines`] puts in one line: logd's line buffer
/// (`logd_codec::LINE_BUF_SIZE`, 256 bytes) less one, so a line and its
/// newline complete one line of logd's history, never two
/// (services/logd/docs/ipc-interface.md § `stream_labels::STREAM_BYTES`).
pub const OWNER_LINE_MAX: usize = 255;

/// The lines that report the owners of `owners`, (profile name, owner)
/// pairs, in their order: each pair as `<name>=<owner>`, the owner in
/// [`OwnerId::hex`], after [`OWNER_LINE_PREFIX`] and with `, ` between two,
/// as many to a line as fit in [`OWNER_LINE_MAX`] bytes. Every pair is in one
/// line, whole: a line holds at least one pair, and two of names of
/// [`crate::LABEL_MAX`] bytes, the longest an image profile's name is.
#[must_use]
pub fn owner_lines<'a>(owners: impl IntoIterator<Item = (&'a str, &'a OwnerId)>) -> Vec<String>
{
    let mut lines = Vec::new();
    let mut line = String::new();
    for (name, owner) in owners
    {
        let hex = owner.hex();
        let hex = core::str::from_utf8(&hex).unwrap_or_default();
        let pair = name.len().saturating_add(1).saturating_add(hex.len());
        if !line.is_empty() && line.len().saturating_add(2).saturating_add(pair) > OWNER_LINE_MAX
        {
            lines.push(core::mem::take(&mut line));
        }
        let separator = if line.is_empty()
        {
            OWNER_LINE_PREFIX
        }
        else
        {
            ", "
        };
        line.push_str(separator);
        line.push_str(name);
        line.push('=');
        line.push_str(hex);
    }
    if !line.is_empty()
    {
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::{LABEL_MAX, Label, PIN_LEN};

    /// The owner of the image profile `name` under a fixed pin.
    fn owner(name: &str) -> OwnerId
    {
        OwnerId::of_image_profile(&[7; PIN_LEN], &Label::new(name.as_bytes()).unwrap())
    }

    /// The pairs of `names`, each with its owner.
    fn pairs(names: &[String]) -> Vec<(String, OwnerId)>
    {
        names.iter().map(|n| (n.clone(), owner(n))).collect()
    }

    /// The lines [`owner_lines`] makes of `pairs`.
    fn lines_of(pairs: &[(String, OwnerId)]) -> Vec<String>
    {
        owner_lines(pairs.iter().map(|(n, o)| (n.as_str(), o)))
    }

    /// The `name=owner` items of `lines`, in order, each line checked for
    /// the prefix and the bound.
    fn items(lines: &[String]) -> Vec<String>
    {
        let mut out = Vec::new();
        for line in lines
        {
            assert!(line.len() <= OWNER_LINE_MAX, "{line:?} is past the bound");
            let rest = line.strip_prefix(OWNER_LINE_PREFIX).expect("the prefix");
            out.extend(rest.split(", ").map(String::from));
        }
        out
    }

    #[test]
    fn every_owner_is_reported_once_in_order_within_the_bound()
    {
        let names: Vec<String> = (0..40).map(|i| alloc::format!("profile-{i}")).collect();
        let pairs = pairs(&names);
        let lines = lines_of(&pairs);
        let expected: Vec<String> = pairs
            .iter()
            .map(|(n, o)| alloc::format!("{n}={}", core::str::from_utf8(&o.hex()).unwrap()))
            .collect();
        assert_eq!(items(&lines), expected);
        assert!(
            lines.len() < names.len() / 3,
            "{} lines for {} owners",
            lines.len(),
            names.len()
        );
    }

    #[test]
    fn a_line_ends_where_the_next_owner_would_pass_the_bound()
    {
        let names: Vec<String> = (0..12).map(|i| alloc::format!("p{i:02}")).collect();
        let pairs = pairs(&names);
        let lines = lines_of(&pairs);
        // Each pair is 3 + 1 + 32 bytes; the prefix is 22: six pairs and
        // their separators make 22 + 6 * 36 + 5 * 2 = 248, a seventh 286.
        assert_eq!(lines.len(), 2);
        assert_eq!(lines.first().map(String::len), Some(248));
        assert_eq!(items(&lines).len(), 12);
    }

    #[test]
    fn two_owners_of_the_longest_names_share_a_line()
    {
        let names: Vec<String> = ['a', 'b', 'c']
            .iter()
            .map(|c| core::iter::repeat_n(*c, LABEL_MAX).collect())
            .collect();
        let lines = lines_of(&pairs(&names));
        assert_eq!(lines.len(), 2);
        assert_eq!(items(&lines).len(), 3);
    }

    #[test]
    fn no_owner_makes_no_line()
    {
        assert_eq!(owner_lines(core::iter::empty()), Vec::<String>::new());
    }
}
