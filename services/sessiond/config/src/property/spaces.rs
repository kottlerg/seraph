// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/property/spaces.rs

//! The contract of the spaces decoder ([`crate::spaces`]) by its own reading
//! of the formats document's § Spaces (services/sessiond/docs/configuration.md):
//! a line's reading ([`space_line_reading`]), its step
//! ([`spaces_step_reading`]) and the whole file's ([`spaces_holds`]), which
//! [`super::sessiond_config_holds`] runs on every input.

use svc_grammar::{Entry, MissingEquals};

use super::words;
use crate::spaces::{self, GRANTS_MAX, SPACES_MAX};
use crate::{Error, ErrorKind, value};

/// The profile's name and whether for read alone, of the grant `word`: the
/// word less a last `:read`, of the name form; `None` otherwise.
fn grant_reading(word: &[u8]) -> Option<(&[u8], bool)>
{
    let (profile, read_only) = match word.strip_suffix(b":read")
    {
        Some(profile) => (profile, true),
        None => (word, false),
    };
    value::is_name(profile).then_some((profile, read_only))
}

/// How the line `key = value` reads by § Spaces: the refusal of a key other
/// than `space`; of a value whose first word is no entry name, that has no
/// word after it, more than [`GRANTS_MAX`] words after it, or a word after
/// it that is no grant (each a value refusal of `space`); of grants whose
/// profiles are not strictly ascending, in word order, met before a word past
/// the bound. Else the space's name.
pub(crate) fn space_line_reading<'a>(key: &str, value: &'a str) -> Result<&'a [u8], ErrorKind>
{
    if key != "space"
    {
        return Err(ErrorKind::UnknownKey);
    }
    let bad = ErrorKind::Value("space");
    let mut all = words(value);
    let name = all
        .next()
        .filter(|word| objsig::app::ident::is_entry_name(word))
        .ok_or(bad)?;
    let mut last: Option<&[u8]> = None;
    for (index, word) in all.enumerate()
    {
        let (profile, _) = grant_reading(word).ok_or(bad)?;
        if last.is_some_and(|last| profile <= last)
        {
            return Err(ErrorKind::Order);
        }
        if index >= GRANTS_MAX
        {
            return Err(bad);
        }
        last = Some(profile);
    }
    last.map(|_| name).ok_or(bad)
}

/// [`spaces::line`] reads `key = value` as [`space_line_reading`] does: the
/// same refusal, or the same name with the grants of the words after it, in
/// order.
pub(crate) fn space_line_holds(key: &str, value: &str)
{
    let got = spaces::line(key, value);
    let same = match (got, space_line_reading(key, value))
    {
        (Ok(space), Ok(name)) =>
        {
            space.name.as_bytes() == name
                && space
                    .grants()
                    .map(|grant| (grant.profile.as_bytes(), grant.read_only))
                    .eq(words(value).skip(1).filter_map(grant_reading))
        }
        (Err(got), Err(read)) => got == read,
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => false,
    };
    assert!(same, "a space line misread");
}

/// What the line `entry` does to `seen`: [`space_line_reading`]'s refusal;
/// the refusal of a name not above the last line's; of a line when
/// [`SPACES_MAX`] are taken; else the name is made the last and the count
/// grows by one.
fn spaces_step_reading<'a>(seen: &mut spaces::Seen<'a>, entry: Entry<'a>) -> Result<(), Error>
{
    let fail = |kind| Error {
        line: entry.line,
        kind,
    };
    let name = space_line_reading(entry.key, entry.value).map_err(fail)?;
    if seen.last.is_some_and(|last| last.as_bytes() >= name)
    {
        return Err(fail(ErrorKind::Order));
    }
    if seen.count >= SPACES_MAX
    {
        return Err(fail(ErrorKind::TooMany));
    }
    seen.last = Some(core::str::from_utf8(name).unwrap_or_default());
    seen.count = seen.count.saturating_add(1);
    Ok(())
}

/// [`spaces::step`] takes `entry` into `seen` as [`spaces_step_reading`]
/// does: the same refusal, or the same state after it.
pub(crate) fn spaces_step_holds(seen: &spaces::Seen<'_>, entry: Entry<'_>)
{
    let mut got = *seen;
    let mut read = *seen;
    let got_result = spaces::step(&mut got, entry);
    let read_result = spaces_step_reading(&mut read, entry);
    assert_eq!(got_result, read_result, "a spaces step misjudged");
    if read_result.is_ok()
    {
        assert_eq!(got, read, "a spaces step misrecorded");
    }
    space_line_holds(entry.key, entry.value);
}

/// [`spaces::decode`] takes `bytes` exactly when every line steps by
/// [`spaces_step_reading`] from the empty state within the formats'
/// alphabet, refusing with the first refusal; a decoded file's spaces are
/// its lines in order, and each profile's grants are the spaces whose line
/// names it.
pub(crate) fn spaces_holds(bytes: &[u8])
{
    let got = spaces::decode(bytes);
    let read = crate::text(bytes).and_then(|text| {
        let mut seen = spaces::Seen::default();
        for entry in svc_grammar::entries(text)
        {
            let entry = entry.map_err(|MissingEquals(line)| Error {
                line,
                kind: ErrorKind::NoSeparator,
            })?;
            spaces_step_holds(&seen, entry);
            spaces_step_reading(&mut seen, entry)?;
        }
        Ok(text)
    });
    assert_eq!(got.map(|_| ()), read.map(|_| ()), "spaces misread");
    let (Ok(decoded), Ok(text)) = (got, read)
    else
    {
        return;
    };
    let lines = svc_grammar::entries(text).filter_map(Result::ok);
    assert!(
        decoded.spaces().map(|space| space.name).eq(lines
            .filter_map(|entry| words(entry.value).next())
            .map(|name| core::str::from_utf8(name).unwrap_or_default())),
        "a space lost"
    );
    for space in decoded.spaces()
    {
        for grant in space.grants()
        {
            assert!(
                decoded
                    .granted(grant.profile)
                    .any(|(granted, held)| granted.name == space.name && held == grant),
                "a grant lost"
            );
        }
    }
}
