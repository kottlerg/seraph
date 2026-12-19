// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/grants.rs

//! The decoder of grants files (docs/application-model.md § Grants): image
//! grants, `/system/config/grants/<profile>.grants`, and a provisioning
//! statement's machine grants, `grants/<profile>.grants`, each for one
//! profile, and image policy's grants ceiling,
//! `/system/config/sessiond/machine.grants` ([`crate::MACHINE_GRANTS_PATH`]).
//!
//! A grants file's name is the profile's, so a profile's grants of one
//! source are one file. Each line is `grant = <identifier> <entry> <ask> ...`:
//! the app's identifier, the entry, and the asks granted, strictly
//! ascending. The ceiling takes a second key, `machine-grant`, of the same
//! value: a `grant` line of the ceiling bounds what a machine grant gives an
//! app of the system scope, and a `machine-grant` line what it gives one of
//! the machine scope ([`Scope`]), so the ceiling an image states for its own
//! app is never had by a machine root's app of the same identifier. No line
//! writes a pin: the reader of each source states whose apps its lines name.
//! [`decode`] and [`decode_ceiling`] walk the lines with [`step`] over a
//! [`Seen`] record. The lines are strictly ascending by identifier, entry and
//! scope, the system scope first, so none repeats and the step keeps only the
//! last. An ask is read by `app_manifest::ask`, the manifest's reader, so a
//! grant names only what a manifest can ask. The grammar and the refusals
//! are the formats document's § Image grants and § Image policy
//! (services/sessiond/docs/configuration.md).

use svc_grammar::{Entry, MissingEquals};

use crate::value::tokens;
use crate::{Error, ErrorKind, at};

/// The key of a grant, and of a ceiling line that bounds the system scope.
pub const GRANT_KEY: &str = "grant";

/// The ceiling's key of a line that bounds the machine scope; refused in a
/// grants file.
pub const MACHINE_GRANT_KEY: &str = "machine-grant";

/// The name [`decode_ceiling`] gives the ceiling, as a grants file's is its
/// profile's.
pub const CEILING_NAME: &str = "machine";

/// What a file of the grants format is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind
{
    /// A profile's grants, of the image or of a provisioning statement:
    /// `grant` lines alone.
    Grants,
    /// Image policy's grants ceiling: `grant` and `machine-grant` lines.
    Ceiling,
}

/// The trust scope a line of the ceiling bounds (docs/signing.md § Scopes):
/// the system scope's before the machine scope's in the order of the lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope
{
    /// A `grant` line: the apps a boot-store root seals. Every line of a
    /// grants file is one.
    System,
    /// A `machine-grant` line of the ceiling: the apps a root of the
    /// statement's trust directory seals.
    Machine,
}

/// One line of a grants file or the ceiling, read: an identifier, an entry,
/// the scope it bounds and its asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant<'a>
{
    /// The app's identifier (`objsig::app::ident::is_identifier`).
    pub identifier: &'a str,
    /// The entry (`objsig::app::ident::is_entry_name`).
    pub entry: &'a str,
    /// The scope the line bounds: [`Scope::System`] for a `grant` line.
    pub scope: Scope,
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

/// The key of the line `key` in a file of `kind`: its scope and the name its
/// value refusals carry.
///
/// # Errors
/// [`ErrorKind::UnknownKey`] for a key the kind does not take.
const fn scope_of(kind: Kind, key: &str) -> Result<(Scope, &'static str), ErrorKind>
{
    match (kind, key.as_bytes())
    {
        (_, b"grant") => Ok((Scope::System, GRANT_KEY)),
        (Kind::Ceiling, b"machine-grant") => Ok((Scope::Machine, MACHINE_GRANT_KEY)),
        _ => Err(ErrorKind::UnknownKey),
    }
}

/// Read one line of a file of `kind`.
///
/// # Errors
/// [`ErrorKind::UnknownKey`] for a key other than `grant`, and in the
/// ceiling `machine-grant`; [`ErrorKind::Value`] for a value that is not an
/// identifier, an entry and one or more asks, each of its form;
/// [`ErrorKind::Order`] for asks that are not strictly ascending.
pub fn line<'a>(kind: Kind, key: &str, value: &'a str) -> Result<Grant<'a>, ErrorKind>
{
    let (scope, name) = scope_of(kind, key)?;
    let bad = ErrorKind::Value(name);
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
        ask_step(name, last, token)?;
        last = Some(token);
    }
    if last.is_none()
    {
        return Err(bad);
    }
    Ok(Grant {
        identifier,
        entry,
        scope,
        value,
    })
}

/// Judge the ask `token` of a line of the key `key` after the ask `last`:
/// an ask `app_manifest::ask` takes, else [`ErrorKind::Value`] of `key`;
/// above `last`, else [`ErrorKind::Order`].
///
/// # Errors
/// As above.
pub fn ask_step(key: &'static str, last: Option<&str>, token: &str) -> Result<(), ErrorKind>
{
    if app_manifest::ask(token.as_bytes()).is_err()
    {
        return Err(ErrorKind::Value(key));
    }
    if last.is_some_and(|last| token <= last)
    {
        return Err(ErrorKind::Order);
    }
    Ok(())
}

/// What the lines of a grants file have set so far: [`step`]'s state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen<'a>
{
    /// The identifier, the entry and the scope of the last line.
    pub last: Option<(&'a str, &'a str, Scope)>,
}

/// Take one line of a file of `kind` into `seen`.
///
/// # Errors
/// [`line`]'s refusals; [`ErrorKind::Order`] for a line whose identifier,
/// entry and scope are not above the last line's (the identifier first, the
/// scope last); each at the line.
pub fn step<'a>(kind: Kind, seen: &mut Seen<'a>, entry: Entry<'a>) -> Result<(), Error>
{
    let refuse = at(entry.line);
    let grant = line(kind, entry.key, entry.value).map_err(refuse)?;
    let key = (grant.identifier, grant.entry, grant.scope);
    if seen.last.is_some_and(|last| last >= key)
    {
        return Err(refuse(ErrorKind::Order));
    }
    seen.last = Some(key);
    Ok(())
}

/// A decoded grants file or ceiling: the validated text, walked again for
/// each answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grants<'a>
{
    /// The profile's name, the file's; [`CEILING_NAME`] for the ceiling.
    pub profile: &'a str,
    /// The validated text.
    text: &'a str,
    /// What the file is.
    kind: Kind,
}

/// Decode the grants of the profile `name`, image grants or a
/// statement's, from its file's `bytes`.
///
/// # Errors
/// The first [`Error`]: [`ErrorKind::Name`] at line 0 for a name not of
/// the name form, the file's alphabet and length ([`crate::text`]), then
/// each line's in order ([`step`]).
pub fn decode<'a>(name: &'a [u8], bytes: &'a [u8]) -> Result<Grants<'a>, Error>
{
    decode_kind(Kind::Grants, name, bytes)
}

/// Decode image policy's grants ceiling from its file's `bytes`.
///
/// # Errors
/// As [`decode`], the name [`CEILING_NAME`].
pub fn decode_ceiling(bytes: &[u8]) -> Result<Grants<'_>, Error>
{
    decode_kind(Kind::Ceiling, CEILING_NAME.as_bytes(), bytes)
}

/// [`decode`] and [`decode_ceiling`]: the file `bytes` of `kind` named
/// `name`.
///
/// # Errors
/// As [`decode`].
pub(crate) fn decode_kind<'a>(
    kind: Kind,
    name: &'a [u8],
    bytes: &'a [u8],
) -> Result<Grants<'a>, Error>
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
        step(kind, &mut seen, entry)?;
    }
    Ok(Grants {
        profile,
        text,
        kind,
    })
}

impl<'a> Grants<'a>
{
    /// Every line, ascending by identifier, entry and scope.
    pub fn lines(&self) -> impl Iterator<Item = Grant<'a>> + use<'a>
    {
        let kind = self.kind;
        svc_grammar::entries(self.text)
            .filter_map(Result::ok)
            .filter_map(move |entry| line(kind, entry.key, entry.value).ok())
    }

    /// The grant of the entry `entry` of the app `identifier`, when a line
    /// names it: in a ceiling, its system scope's line.
    #[must_use]
    pub fn for_entry(&self, identifier: &str, entry: &str) -> Option<Grant<'a>>
    {
        self.bound(Scope::System, identifier, entry)
    }

    /// The line of the scope `scope` for the entry `entry` of the app
    /// `identifier`, when one names it.
    #[must_use]
    pub fn bound(&self, scope: Scope, identifier: &str, entry: &str) -> Option<Grant<'a>>
    {
        self.lines().find(|grant| {
            grant.identifier == identifier && grant.entry == entry && grant.scope == scope
        })
    }
}

#[cfg(test)]
mod tests
{
    use app_manifest::Ask;

    use super::{Kind, Scope, decode, decode_ceiling, line};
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
            assert_eq!(line(Kind::Grants, key, text), Err(kind), "{key} = {text}");
            assert_eq!(line(Kind::Ceiling, key, text), Err(kind), "{key} = {text}");
        }
        assert_eq!(
            line(Kind::Grants, "machine-grant", "a.b c files"),
            Err(ErrorKind::UnknownKey)
        );
        let machine = ErrorKind::Value("machine-grant");
        for (text, kind) in [
            ("a.b", machine),
            ("a.b c nothing", machine),
            ("a.b c home files", ErrorKind::Order),
        ]
        {
            assert_eq!(
                line(Kind::Ceiling, "machine-grant", text),
                Err(kind),
                "{text}"
            );
        }
    }

    // Defect caught: a machine-grant line read in a grants file, so a
    // statement or an image names a scope only the ceiling bounds; or a
    // ceiling line read for the other scope, so the ceiling an image states
    // for its own app is had by a machine root's app of its identifier.
    #[test]
    fn the_ceiling_bounds_each_scope_by_its_own_line()
    {
        let text = b"grant = org.example.edit main files home
                     machine-grant = org.example.edit main files
                     machine-grant = org.example.view main pty
";
        let ceiling = decode_ceiling(text).unwrap();
        assert_eq!(ceiling.profile, "machine");
        let system = ceiling
            .bound(Scope::System, "org.example.edit", "main")
            .unwrap();
        assert!(system.asks().eq([Ask::Files, Ask::Home]));
        let machine = ceiling
            .bound(Scope::Machine, "org.example.edit", "main")
            .unwrap();
        assert!(machine.asks().eq([Ask::Files]));
        assert!(
            ceiling
                .bound(Scope::System, "org.example.view", "main")
                .is_none()
        );
        assert!(ceiling.for_entry("org.example.view", "main").is_none());
        assert_eq!(ceiling.lines().count(), 3);
        let error = decode(b"console", text).unwrap_err();
        assert_eq!((error.line, error.kind), (2, ErrorKind::UnknownKey));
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
        for text in [
            &b"machine-grant = a.b c files\ngrant = a.b c files\n"[..],
            b"machine-grant = a.b c files\nmachine-grant = a.b c home\n",
            b"grant = a.b d files\nmachine-grant = a.b c files\n",
        ]
        {
            let error = decode_ceiling(text).unwrap_err();
            assert_eq!((error.line, error.kind), (2, ErrorKind::Order));
        }
        decode_ceiling(b"grant = a.b c files\nmachine-grant = a.b c files\ngrant = a.b d files\n")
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
    //! The decoder of grants files and the ceiling proved in the induction form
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

    use super::{Kind, Scope, Seen};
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

    /// Every line form of a grants file with each outcome: taken with one ask
    /// and with two; refused for another key, `machine-grant` among them, an
    /// empty value, a missing entry, no ask, an identifier and an entry out
    /// of their forms, an ask out of the vocabulary, and asks out of order.
    /// The bound covers the longest value, 17 bytes, and the longest key, 13.
    #[kani::proof]
    #[kani::unwind(19)]
    fn grant_line_holds_on_every_line_form()
    {
        let line = |key, value| property::grant_line_holds(Kind::Grants, key, value);
        line("grant", "a.b c files");
        line("grant", "a.b c files home");
        line("grants", "a.b c files");
        line("machine-grant", "a.b c files");
        line("grant", "");
        line("grant", "a.b");
        line("grant", "a.b c");
        line("grant", "a c files");
        line("grant", "a.b C files");
        line("grant", "a.b c nothing");
        line("grant", "a.b c home files");
    }

    /// Every line form of the ceiling with each outcome: `grant` taken, and
    /// another key refused; `machine-grant` taken with one ask and with two,
    /// and refused for an empty value, a missing entry, no ask, an identifier
    /// and an entry out of their forms, an ask out of the vocabulary, and
    /// asks out of order. The bound is
    /// [`grant_line_holds_on_every_line_form`]'s.
    #[kani::proof]
    #[kani::unwind(19)]
    fn ceiling_line_holds_on_every_line_form()
    {
        let line = |key, value| property::grant_line_holds(Kind::Ceiling, key, value);
        line("grant", "a.b c files");
        line("grants", "a.b c files");
        line("machine-grant", "a.b c files");
        line("machine-grant", "a.b c files home");
        line("machine-grant", "");
        line("machine-grant", "a.b");
        line("machine-grant", "a.b c");
        line("machine-grant", "a c files");
        line("machine-grant", "a.b C files");
        line("machine-grant", "a.b c nothing");
        line("machine-grant", "a.b c home files");
    }

    /// One line of a grants file from any state, the last line's identifier
    /// and entry `a.b c`, `a.b d` or none, all of the system scope, the one
    /// a grants file's lines take: a line above, below and equal to it in
    /// each of the identifier and the entry, a `machine-grant` line, and a
    /// line refused. The bound is
    /// [`grant_line_holds_on_every_line_form`]'s.
    #[kani::proof]
    #[kani::unwind(19)]
    fn grants_step_holds_from_any_state()
    {
        let seen = Seen {
            last: match kani::any::<u8>()
            {
                0 => Some(("a.b", "c", Scope::System)),
                1 => Some(("a.b", "d", Scope::System)),
                _ => None,
            },
        };
        let line = kani::any();
        let step = |key, value| {
            property::grants_step_holds(Kind::Grants, &seen, Entry { line, key, value });
        };
        step("grant", "a.b c files");
        step("machine-grant", "a.b c files");
        step("grant", "a.b d files");
        step("grant", "a.c a files");
        step("grant", "a.a z files");
        step("grant", "a.b c");
    }

    /// One line of the ceiling from any state, the last line's identifier,
    /// entry and scope `a.b c` of the system scope or the machine scope,
    /// `a.b d` of the system scope, or none: a line above, below and equal
    /// to it in each of the identifier, the entry and the scope, and a line
    /// refused. The bound is [`grant_line_holds_on_every_line_form`]'s.
    #[kani::proof]
    #[kani::unwind(19)]
    fn ceiling_step_holds_from_any_state()
    {
        let seen = Seen {
            last: match kani::any::<u8>()
            {
                0 => Some(("a.b", "c", Scope::System)),
                1 => Some(("a.b", "c", Scope::Machine)),
                2 => Some(("a.b", "d", Scope::System)),
                _ => None,
            },
        };
        let line = kani::any();
        let step = |key, value| {
            property::grants_step_holds(Kind::Ceiling, &seen, Entry { line, key, value });
        };
        step("grant", "a.b c files");
        step("machine-grant", "a.b c files");
        step("grant", "a.b d files");
        step("grant", "a.c a files");
        step("grant", "a.a z files");
        step("grant", "a.b c");
    }
}
