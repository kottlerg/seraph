// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/spaces.rs

//! The decoder of a spaces file (docs/filesystem-layout.md § Owners): the
//! image's, `/system/config/sessiond/spaces.conf` ([`crate::SPACES_PATH`]),
//! and a provisioning statement's, its member `spaces.conf`
//! ([`crate::STATEMENT_SPACES_NAME`]).
//!
//! Each line is `space = <name> <grant> ...`: the space's name, then the
//! profiles whose owners it is granted to, each `<profile>` for read and
//! write or `<profile>:read` for read alone, strictly ascending by the
//! profile's name. The lines are strictly ascending by the space's name, so
//! none repeats, and a file holds at most [`SPACES_MAX`] of them and a line
//! at most [`GRANTS_MAX`] grants. [`decode`] walks the lines with [`step`]
//! over a [`Seen`] record. The grammar and the refusals are the formats
//! document's § Spaces (services/sessiond/docs/configuration.md).

use svc_grammar::{Entry, MissingEquals};

use crate::value::{self, tokens};
use crate::{Error, ErrorKind, at};

/// The key of a space's line.
pub const SPACE_KEY: &str = "space";

/// The suffix of a read-only grant, after the profile's name.
pub const READ_SUFFIX: &str = ":read";

/// The most spaces a file defines, and the most a profile is granted from
/// the image's file and a statement's together ([`judge_grant`]):
/// `viewd_labels::SPACES_MAX`, the view's bound.
pub const SPACES_MAX: usize = ipc::viewd_labels::SPACES_MAX;

/// The most grants a space's line holds.
pub const GRANTS_MAX: usize = 8;

/// The longest space name: an entry name's bound, the owner registry's
/// label and the view's name bound.
pub const NAME_MAX: usize = objsig::app::ident::ENTRY_NAME_MAX;

/// One grant of a space: the profile whose owner holds it, and whether for
/// read alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant<'a>
{
    /// The profile's name (`value::is_name`).
    pub profile: &'a str,
    /// Granted for read alone (`:read`); for read and write otherwise.
    pub read_only: bool,
}

/// The grant `token` reads as: a profile's name, then `:read` or nothing;
/// `None` when it reads as neither.
#[must_use]
pub fn grant(token: &str) -> Option<Grant<'_>>
{
    let (profile, read_only) = match token.strip_suffix(READ_SUFFIX)
    {
        Some(profile) => (profile, true),
        None => (token, false),
    };
    value::is_name(profile.as_bytes()).then_some(Grant { profile, read_only })
}

/// One line of a spaces file, read: the space's name and its grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Space<'a>
{
    /// The space's name (`objsig::app::ident::is_entry_name`).
    pub name: &'a str,
    /// The line's whole value, its grants after the name.
    value: &'a str,
}

impl<'a> Space<'a>
{
    /// The grants, ascending by the profile's name.
    pub fn grants(&self) -> impl Iterator<Item = Grant<'a>> + use<'a>
    {
        tokens(self.value).skip(1).filter_map(grant)
    }

    /// The line's words: the space's name, then each grant as the file
    /// gives it.
    pub fn words(&self) -> impl Iterator<Item = &'a str> + use<'a>
    {
        tokens(self.value)
    }

    /// The grant to the profile `profile`, when the line names it.
    #[must_use]
    pub fn grant_to(&self, profile: &str) -> Option<Grant<'a>>
    {
        self.grants().find(|grant| grant.profile == profile)
    }
}

/// Why sessiond refuses a grant of a space it takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unheld
{
    /// No profile of the grant's name was taken.
    NoProfile,
    /// The profile is granted [`SPACES_MAX`] spaces already, the most its
    /// session's view holds.
    Full,
}

/// Judge a grant of a space to a profile, `held` the count of spaces
/// granted to that profile already, the image's and the statement's
/// together, or `None` when no profile of its name was taken.
///
/// # Errors
///
/// [`Unheld::NoProfile`] for `None`, and [`Unheld::Full`] for a count of
/// [`SPACES_MAX`] or more.
pub const fn judge_grant(held: Option<usize>) -> Result<(), Unheld>
{
    match held
    {
        None => Err(Unheld::NoProfile),
        Some(held) if held >= SPACES_MAX => Err(Unheld::Full),
        Some(_) => Ok(()),
    }
}

/// Read one line of a spaces file.
///
/// # Errors
/// [`ErrorKind::UnknownKey`] for a key other than `space`;
/// [`ErrorKind::Value`] for a value that is not a space's name and one to
/// [`GRANTS_MAX`] grants, each of its form; [`ErrorKind::Order`] for
/// grants whose profiles are not strictly ascending.
pub fn line<'a>(key: &str, value: &'a str) -> Result<Space<'a>, ErrorKind>
{
    if key != SPACE_KEY
    {
        return Err(ErrorKind::UnknownKey);
    }
    let bad = ErrorKind::Value(SPACE_KEY);
    let mut words = tokens(value);
    let name = words
        .next()
        .filter(|word| objsig::app::ident::is_entry_name(word.as_bytes()))
        .ok_or(bad)?;
    let mut last: Option<&str> = None;
    let mut count = 0usize;
    for token in words
    {
        let profile = grant(token).ok_or(bad)?.profile;
        if last.is_some_and(|last| profile <= last)
        {
            return Err(ErrorKind::Order);
        }
        count = count.saturating_add(1);
        if count > GRANTS_MAX
        {
            return Err(bad);
        }
        last = Some(profile);
    }
    if last.is_none()
    {
        return Err(bad);
    }
    Ok(Space { name, value })
}

/// What the lines of a spaces file have set so far: [`step`]'s state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen<'a>
{
    /// The last line's space name.
    pub last: Option<&'a str>,
    /// The lines taken.
    pub count: usize,
}

/// Take one line of a spaces file into `seen`.
///
/// # Errors
/// [`line`]'s refusals; [`ErrorKind::Order`] for a space name not above
/// the last line's; [`ErrorKind::TooMany`] for a line past
/// [`SPACES_MAX`]; each at the line.
pub fn step<'a>(seen: &mut Seen<'a>, entry: Entry<'a>) -> Result<(), Error>
{
    let refuse = at(entry.line);
    let space = line(entry.key, entry.value).map_err(refuse)?;
    if seen.last.is_some_and(|last| last >= space.name)
    {
        return Err(refuse(ErrorKind::Order));
    }
    if seen.count >= SPACES_MAX
    {
        return Err(refuse(ErrorKind::TooMany));
    }
    seen.last = Some(space.name);
    seen.count = seen.count.saturating_add(1);
    Ok(())
}

/// A decoded spaces file: the validated text, walked again for each answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spaces<'a>
{
    /// The validated text.
    text: &'a str,
}

/// Decode a spaces file, the image's or a statement's, from its `bytes`.
///
/// # Errors
/// The first [`Error`]: the file's alphabet and length ([`crate::text`]),
/// then each line's in order ([`step`]).
pub fn decode(bytes: &[u8]) -> Result<Spaces<'_>, Error>
{
    let text = crate::text(bytes)?;
    let mut seen = Seen::default();
    for entry in svc_grammar::entries(text)
    {
        let entry = entry.map_err(|MissingEquals(line)| Error {
            line,
            kind: ErrorKind::NoSeparator,
        })?;
        step(&mut seen, entry)?;
    }
    Ok(Spaces { text })
}

impl<'a> Spaces<'a>
{
    /// Every space, ascending by name.
    pub fn spaces(&self) -> impl Iterator<Item = Space<'a>> + use<'a>
    {
        svc_grammar::entries(self.text)
            .filter_map(Result::ok)
            .filter_map(|entry| line(entry.key, entry.value).ok())
    }

    /// The spaces granted to the profile `profile`, each with its grant,
    /// ascending by name.
    pub fn granted<'p>(
        &self,
        profile: &'p str,
    ) -> impl Iterator<Item = (Space<'a>, Grant<'a>)> + use<'a, 'p>
    {
        self.spaces()
            .filter_map(move |space| space.grant_to(profile).map(|grant| (space, grant)))
    }
}

#[cfg(test)]
mod tests
{
    use core::fmt::Write;

    use super::{GRANTS_MAX, Grant, SPACES_MAX, Unheld, decode, judge_grant, line};
    use crate::ErrorKind;

    // Defect caught: a profile granted more spaces, from the image's file and
    // a statement's together, than its session's view holds, so viewd
    // refuses the session's `SPACES` and the session does not open; a grant
    // to a profile not taken kept.
    #[test]
    fn a_grant_past_the_view_bound_or_to_no_profile_is_refused()
    {
        assert_eq!(judge_grant(Some(0)), Ok(()));
        assert_eq!(judge_grant(Some(SPACES_MAX - 1)), Ok(()));
        assert_eq!(judge_grant(Some(SPACES_MAX)), Err(Unheld::Full));
        assert_eq!(judge_grant(Some(usize::MAX)), Err(Unheld::Full));
        assert_eq!(judge_grant(None), Err(Unheld::NoProfile));
    }

    #[test]
    fn a_space_names_its_grants_and_their_rights()
    {
        let text = b"# Spaces
space = media base family:read
space = shared base
";
        let spaces = decode(text).unwrap();
        assert_eq!(spaces.spaces().count(), 2);
        let base: Vec<_> = spaces
            .granted("base")
            .map(|(space, grant)| (space.name, grant.read_only))
            .collect();
        assert_eq!(base, [("media", false), ("shared", false)]);
        let family: Vec<_> = spaces
            .granted("family")
            .map(|(space, grant)| (space.name, grant.read_only))
            .collect();
        assert_eq!(family, [("media", true)]);
        assert_eq!(spaces.granted("console").count(), 0);
        let media = spaces.spaces().next().unwrap();
        assert!(media.grants().eq([
            Grant {
                profile: "base",
                read_only: false
            },
            Grant {
                profile: "family",
                read_only: true
            },
        ]));
        decode(b"").unwrap();
    }

    #[test]
    fn each_line_out_of_form_is_refused()
    {
        let value = ErrorKind::Value("space");
        for (key, text, kind) in [
            ("spaces", "media base", ErrorKind::UnknownKey),
            ("grant", "media base", ErrorKind::UnknownKey),
            ("space", "", value),
            ("space", "media", value),
            ("space", "Media base", value),
            ("space", "me/dia base", value),
            ("space", "media Base", value),
            ("space", "media base:write", value),
            ("space", "media base:read:read", value),
            ("space", "media :read", value),
            ("space", "media family base", ErrorKind::Order),
            ("space", "media base base:read", ErrorKind::Order),
        ]
        {
            assert_eq!(line(key, text), Err(kind), "{key} = {text}");
        }
        let most: Vec<String> = (0..GRANTS_MAX).map(|n| format!("p{n}")).collect();
        line("space", &format!("media {}", most.join(" "))).unwrap();
        assert_eq!(
            line("space", &format!("media {} q", most.join(" "))),
            Err(value)
        );
    }

    #[test]
    fn lines_out_of_order_or_past_the_bound_are_refused_at_the_line()
    {
        for text in [
            &b"space = b p
space = a p
"[..],
            b"space = a p
space = a q
",
        ]
        {
            let error = decode(text).unwrap_err();
            assert_eq!((error.line, error.kind), (2, ErrorKind::Order));
        }
        let mut text = String::new();
        for n in 0..SPACES_MAX
        {
            writeln!(text, "space = s{n} p").unwrap();
        }
        decode(text.as_bytes()).unwrap();
        text.push_str(
            "space = t p
",
        );
        let error = decode(text.as_bytes()).unwrap_err();
        assert_eq!(
            (error.line, error.kind),
            (SPACES_MAX + 1, ErrorKind::TooMany)
        );
    }
}

#[cfg(kani)]
mod proofs
{
    //! The decoder of spaces files proved in the induction form
    //! (docs/testing.md § Bounded verification, Parser proofs): one line's
    //! reading and its step from any state, each on every outcome as constant
    //! text. [`decode`](super::decode)'s loop over the lines
    //! (`svc_grammar::entries`, proved in its crate), its alphabet read, the
    //! walk of a line's words (`crate::value::Tokens`) and the accessors'
    //! walks of the validated text are the drivers the replay test and the
    //! fuzz target check through `property::spaces::spaces_holds`. The name
    //! forms are `objsig`'s and `value::is_name`.

    use svc_grammar::Entry;

    use super::{SPACES_MAX, Seen};
    use crate::property::spaces as property;

    /// Every line form with each outcome: taken with one grant, with a
    /// read-only grant and with two; refused for another key, an empty value,
    /// no grant, a name and a profile out of their forms, a suffix other than
    /// `:read`, and profiles out of order. The bound covers the longest
    /// value, 17 bytes.
    #[kani::proof]
    #[kani::unwind(19)]
    fn space_line_holds_on_every_line_form()
    {
        let line = property::space_line_holds;
        line("space", "m p");
        line("space", "m p:read");
        line("space", "m p q:read");
        line("spaces", "m p");
        line("space", "");
        line("space", "m");
        line("space", "M p");
        line("space", "m P");
        line("space", "m p:write");
        line("space", "m q p");
        line("space", "m p p:read");
    }

    /// One line from any state: the last space's name `b` or none, and a
    /// count below the bound or at it; a line above, below and equal to the
    /// last, and a line refused. The bound is
    /// [`space_line_holds_on_every_line_form`]'s.
    #[kani::proof]
    #[kani::unwind(19)]
    fn spaces_step_holds_from_any_state()
    {
        let seen = Seen {
            last: if kani::any() { Some("b") } else { None },
            count: if kani::any() { SPACES_MAX } else { 1 },
        };
        let line = kani::any();
        let step = |key, value| property::spaces_step_holds(&seen, Entry { line, key, value });
        step("space", "c p");
        step("space", "a p");
        step("space", "b p");
        step("space", "c");
    }
}
