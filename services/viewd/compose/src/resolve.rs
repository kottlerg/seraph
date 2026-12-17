// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/resolve.rs

//! What a resolve answers from: the view it is asked in, and the entry an
//! executable's path names (`services/viewd/docs/ipc-interface.md`
//! § `RESOLVE_COMMAND` and § `RESOLVE_APP`).

/// The part of a view a resolve answers from: the session view's for the
/// leader's resolver and the leader's job badge, a launch view's for the
/// job badge that names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolvable<'a>
{
    /// Whether the view holds `/commands`.
    pub commands: bool,
    /// The apps the view's `/apps` lists, by their index in the session
    /// view, ascending; `None` for every app of the session view.
    pub apps: Option<&'a [usize]>,
}

impl Resolvable<'_>
{
    /// The session view's: every command and every app.
    pub const SESSION: Resolvable<'static> = Resolvable {
        commands: true,
        apps: None,
    };

    /// Whether a command of `/commands` resolves in the view.
    #[must_use]
    pub const fn command(&self) -> bool
    {
        self.commands
    }

    /// Whether the app at `index` of the session view resolves in the view:
    /// its `/apps` lists it.
    #[must_use]
    pub fn app(&self, index: usize) -> bool
    {
        self.apps
            .is_none_or(|apps| apps.binary_search(&index).is_ok())
    }
}

/// Why no one entry is named by an executable's path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByExec
{
    /// No entry runs the path.
    Absent,
    /// Two or more entries run it: the seal format keys entries by name
    /// alone, so the path does not name one.
    Ambiguous,
}

/// The name of the one entry of `entries`, as (name, executable path)
/// pairs, whose executable is `exec`.
///
/// # Errors
///
/// [`ByExec`].
pub fn by_exec<'e>(
    entries: impl IntoIterator<Item = (&'e [u8], &'e [u8])>,
    exec: &[u8],
) -> Result<&'e [u8], ByExec>
{
    let mut running = entries
        .into_iter()
        .filter(|&(_, path)| path == exec)
        .map(|(name, _)| name);
    let name = running.next().ok_or(ByExec::Absent)?;
    match running.next()
    {
        None => Ok(name),
        Some(_) => Err(ByExec::Ambiguous),
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: an executable's path resolved to the first of two
    // entries that run it, to an entry whose path it only prefixes, or to
    // none when one runs it.
    #[test]
    fn an_executable_names_its_one_entry_or_none()
    {
        let entries = [
            (&b"edit"[..], &b"bin/edit"[..]),
            (b"view", b"bin/edit"),
            (b"shell", b"bin/sh"),
        ];
        assert_eq!(by_exec(entries, b"bin/sh"), Ok(&b"shell"[..]));
        assert_eq!(by_exec(entries, b"bin/edit"), Err(ByExec::Ambiguous));
        assert_eq!(by_exec(entries, b"bin/s"), Err(ByExec::Absent));
        assert_eq!(by_exec(entries, b"bin/sh/x"), Err(ByExec::Absent));
        assert_eq!(by_exec([], b"bin/sh"), Err(ByExec::Absent));
    }

    // Defect caught: a launch view's resolve answering an app its `/apps`
    // does not list, or a command when it does not hold `/commands`.
    #[test]
    fn a_resolve_answers_only_from_its_view()
    {
        let listed = [1, 4];
        let launched = Resolvable {
            commands: false,
            apps: Some(&listed),
        };
        assert!(!launched.command());
        assert!(launched.app(1) && launched.app(4));
        assert!(!launched.app(0) && !launched.app(2) && !launched.app(5));
        assert!(Resolvable::SESSION.command());
        assert!(Resolvable::SESSION.app(0) && Resolvable::SESSION.app(255));
    }
}
