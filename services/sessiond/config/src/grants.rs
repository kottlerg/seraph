// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/grants.rs

//! The decoder of image grants, `/system/config/grants/<profile>.grants`:
//! for each app identity and entry, the asks the image grants it in the
//! profile's sessions (docs/application-model.md § Grants).
//!
//! The file's name is the profile's, so a profile's image grants are one
//! file. Each line is `grant = <identifier> <entry> <ask> ...`: the app's
//! identifier, the entry, and the asks granted, strictly ascending. The
//! identity is the identifier with the root pin that verified the grants
//! file, which the reader passes on and no line writes. [`decode`] walks the
//! lines with [`step`] over a [`Seen`] record. The lines are strictly
//! ascending by identifier and entry, so none repeats and the step keeps
//! only the last. An ask is read by `app_manifest::ask`, the manifest's
//! reader, so a grant names only what a manifest can ask. The grammar and the
//! refusals are the formats document's § Image grants
//! (services/sessiond/docs/configuration.md).

use svc_grammar::{Entry, MissingEquals};

use crate::value::tokens;
use crate::{Error, ErrorKind, at};

/// The one key of image grants.
pub const GRANT_KEY: &str = "grant";

/// One line of image grants, read: an identifier, an entry and its asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant<'a>
{
    /// The app's identifier (`objsig::app::ident::is_identifier`).
    pub identifier: &'a str,
    /// The entry (`objsig::app::ident::is_entry_name`).
    pub entry: &'a str,
    /// The line's whole value, its asks after the identifier and the entry.
    value: &'a str,
}

impl<'a> Grant<'a>
{
    /// The asks granted, ascending; each is one `app_manifest::ask` takes.
    pub fn asks(&self) -> impl Iterator<Item = app_manifest::Ask<'a>> + use<'a>
    {
        tokens(self.value)
            .skip(2)
            .filter_map(|token| app_manifest::ask(token.as_bytes()).ok())
    }
}

/// Read one line of image grants.
///
/// # Errors
/// [`ErrorKind::UnknownKey`] for a key other than `grant`;
/// [`ErrorKind::Value`] for a value that is not an identifier, an entry and
/// one or more asks, each of its form; [`ErrorKind::Order`] for asks that
/// are not strictly ascending.
pub fn line<'a>(key: &str, value: &'a str) -> Result<Grant<'a>, ErrorKind>
{
    if key != GRANT_KEY
    {
        return Err(ErrorKind::UnknownKey);
    }
    let bad = ErrorKind::Value(GRANT_KEY);
    let mut words = tokens(value);
    let identifier = words
        .next()
        .filter(|word| objsig::app::ident::is_identifier(word.as_bytes()))
        .ok_or(bad)?;
    let entry = words
        .next()
        .filter(|word| objsig::app::ident::is_entry_name(word.as_bytes()))
        .ok_or(bad)?;
    let mut last = None;
    for token in words
    {
        ask_step(last, token)?;
        last = Some(token);
    }
    if last.is_none()
    {
        return Err(bad);
    }
    Ok(Grant {
        identifier,
        entry,
        value,
    })
}

/// Judge the ask `token` of a grant after the ask `last`: an ask
/// `app_manifest::ask` takes, else [`ErrorKind::Value`]; above `last`,
/// else [`ErrorKind::Order`].
///
/// # Errors
/// As above.
pub fn ask_step(last: Option<&str>, token: &str) -> Result<(), ErrorKind>
{
    if app_manifest::ask(token.as_bytes()).is_err()
    {
        return Err(ErrorKind::Value(GRANT_KEY));
    }
    if last.is_some_and(|last| token <= last)
    {
        return Err(ErrorKind::Order);
    }
    Ok(())
}

/// What the lines of image grants have set so far: [`step`]'s state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen<'a>
{
    /// The identifier and the entry of the last line.
    pub last: Option<(&'a str, &'a str)>,
}

/// Take one line of image grants into `seen`.
///
/// # Errors
/// [`line`]'s refusals; [`ErrorKind::Order`] for a line whose identifier
/// and entry are not above the last line's (the identifier first); each at
/// the line.
pub fn step<'a>(seen: &mut Seen<'a>, entry: Entry<'a>) -> Result<(), Error>
{
    let refuse = at(entry.line);
    let grant = line(entry.key, entry.value).map_err(refuse)?;
    let pair = (grant.identifier, grant.entry);
    if seen.last.is_some_and(|last| last >= pair)
    {
        return Err(refuse(ErrorKind::Order));
    }
    seen.last = Some(pair);
    Ok(())
}

/// Decoded image grants of one profile: the validated text, walked again
/// for each answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grants<'a>
{
    /// The profile's name, the file's.
    pub profile: &'a str,
    /// The validated text.
    text: &'a str,
}

/// Decode the image grants of the profile `name`, from its file's `bytes`.
///
/// # Errors
/// The first [`Error`]: [`ErrorKind::Name`] at line 0 for a name not of
/// the name form, the file's alphabet and length ([`crate::text`]), then
/// each line's in order ([`step`]).
pub fn decode<'a>(name: &'a [u8], bytes: &'a [u8]) -> Result<Grants<'a>, Error>
{
    let profile = crate::profile::profile_name(name)?;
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
    Ok(Grants { profile, text })
}

impl<'a> Grants<'a>
{
    /// Every grant, ascending by identifier and entry.
    pub fn lines(&self) -> impl Iterator<Item = Grant<'a>> + use<'a>
    {
        svc_grammar::entries(self.text)
            .filter_map(Result::ok)
            .filter_map(|entry| line(entry.key, entry.value).ok())
    }

    /// The grant of the entry `entry` of the app `identifier`, when a line
    /// names it.
    #[must_use]
    pub fn for_entry(&self, identifier: &str, entry: &str) -> Option<Grant<'a>>
    {
        self.lines()
            .find(|grant| grant.identifier == identifier && grant.entry == entry)
    }
}

#[cfg(test)]
mod tests
{
    use app_manifest::Ask;

    use super::{decode, line};
    use crate::ErrorKind;

    // Defect caught: a grants file read as granting more, or other, than its
    // lines state.
    #[test]
    fn a_grant_names_an_entry_and_its_asks()
    {
        let text = b"# Image grants\ngrant = org.example.edit main files home\n\
                     grant = org.example.edit tool temp\ngrant = org.example.view main pty\n";
        let grants = decode(b"console", text).unwrap();
        assert_eq!(grants.profile, "console");
        let main = grants.for_entry("org.example.edit", "main").unwrap();
        assert!(main.asks().eq([Ask::Files, Ask::Home]));
        let tool = grants.for_entry("org.example.edit", "tool").unwrap();
        assert!(tool.asks().eq([Ask::Temp]));
        assert!(grants.for_entry("org.example.edit", "other").is_none());
        assert!(grants.for_entry("org.example", "main").is_none());
        assert_eq!(grants.lines().count(), 3);
    }

    // Defect caught: a line out of the format taken, so an image grants what
    // no manifest can ask, or twice.
    #[test]
    fn each_line_out_of_form_is_refused()
    {
        let value = ErrorKind::Value("grant");
        for (key, text, kind) in [
            ("grants", "a.b c files", ErrorKind::UnknownKey),
            ("grant", "", value),
            ("grant", "a.b", value),
            ("grant", "a.b c", value),
            ("grant", "a c files", value),
            ("grant", "a.b C files", value),
            ("grant", "a.b c /files", value),
            ("grant", "a.b c net:grant", value),
            ("grant", "a.b c devmgr.audio", value),
            ("grant", "a.b c nothing", value),
            ("grant", "a.b c home files", ErrorKind::Order),
            ("grant", "a.b c files files", ErrorKind::Order),
        ]
        {
            assert_eq!(line(key, text), Err(kind), "{key} = {text}");
        }
    }

    // Defect caught: a repeated or unordered line taken, so one entry's grant
    // depends on which line a reader finds first.
    #[test]
    fn lines_out_of_order_are_refused_at_the_line()
    {
        for text in [
            &b"grant = a.b c files\ngrant = a.b c home\n"[..],
            b"grant = a.b d files\ngrant = a.b c files\n",
            b"grant = a.c a files\ngrant = a.b z files\n",
        ]
        {
            let error = decode(b"p", text).unwrap_err();
            assert_eq!((error.line, error.kind), (2, ErrorKind::Order));
        }
        decode(
            b"p",
            b"grant = a.b c files\ngrant = a.b d files\ngrant = a.c a files\n",
        )
        .unwrap();
    }

    // Defect caught: a grants file whose name is no profile's taken.
    #[test]
    fn a_name_out_of_form_is_refused()
    {
        let error = decode(b"Console", b"").unwrap_err();
        assert_eq!((error.line, error.kind), (0, ErrorKind::Name));
        decode(b"console", b"").unwrap();
    }
}

#[cfg(kani)]
mod proofs
{
    //! The decoder of image grants proved in the induction form
    //! (docs/testing.md § Bounded verification, Parser proofs): one ask after
    //! any ask, one line's reading and its step from any state, each on every
    //! outcome as constant text. [`decode`]'s loop over the lines
    //! (`svc_grammar::entries`, proved in its crate), its name and alphabet
    //! reads, the walk of a line's words (`crate::value::Tokens`) and the
    //! accessors' walks of the validated text are the drivers the replay test
    //! and the fuzz target check through `property::grants_holds`. The ask
    //! reader is `app_manifest::ask`, proved in its crate, and the name forms
    //! `objsig`'s.

    use svc_grammar::Entry;

    use super::Seen;
    use crate::property;

    /// One ask after any ask: taken first and above the last; refused below
    /// it, equal to it, out of the vocabulary, a path, a grant and a device
    /// class. Each call is on constant text, so the solver reads its lengths
    /// and bytes as constants; the bound covers the longest token,
    /// `devmgr.audio`, 12 bytes.
    #[kani::proof]
    #[kani::unwind(14)]
    fn ask_step_holds_on_each_outcome()
    {
        property::ask_step_holds(None, "files");
        property::ask_step_holds(Some("files"), "home");
        property::ask_step_holds(Some("home"), "files");
        property::ask_step_holds(Some("files"), "files");
        property::ask_step_holds(None, "nothing");
        property::ask_step_holds(None, "/files");
        property::ask_step_holds(None, "net:grant");
        property::ask_step_holds(None, "devmgr.audio");
    }

    /// Every line form with each outcome: taken with one ask and with two;
    /// refused for another key, an empty value, a missing entry, no ask, an
    /// identifier and an entry out of their forms, an ask out of the
    /// vocabulary, and asks out of order. The bound covers the longest value,
    /// 17 bytes.
    #[kani::proof]
    #[kani::unwind(19)]
    fn grant_line_holds_on_every_line_form()
    {
        property::grant_line_holds("grant", "a.b c files");
        property::grant_line_holds("grant", "a.b c files home");
        property::grant_line_holds("grants", "a.b c files");
        property::grant_line_holds("grant", "");
        property::grant_line_holds("grant", "a.b");
        property::grant_line_holds("grant", "a.b c");
        property::grant_line_holds("grant", "a c files");
        property::grant_line_holds("grant", "a.b C files");
        property::grant_line_holds("grant", "a.b c nothing");
        property::grant_line_holds("grant", "a.b c home files");
    }

    /// One line of image grants from any state, the last line's identifier
    /// and entry `a.b c`, `a.b d` or none: a line above, below and equal to
    /// it in each of the identifier and the entry, and a line refused. The
    /// bound is [`grant_line_holds_on_every_line_form`]'s.
    #[kani::proof]
    #[kani::unwind(19)]
    fn grants_step_holds_from_any_state()
    {
        let seen = Seen {
            last: match kani::any::<u8>()
            {
                0 => Some(("a.b", "c")),
                1 => Some(("a.b", "d")),
                _ => None,
            },
        };
        let line = kani::any();
        let step = |value| {
            property::grants_step_holds(
                &seen,
                Entry {
                    line,
                    key: "grant",
                    value,
                },
            );
        };
        step("a.b c files");
        step("a.b d files");
        step("a.c a files");
        step("a.a z files");
        step("a.b c");
    }
}
