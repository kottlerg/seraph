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

    // Defect caught: for some listing of a launch view's `/apps`, an app
    // outside it resolved or one in it refused; for some seal, a path
    // answered otherwise than by the count of entries that run it.
    #[test]
    fn every_listing_and_every_seal_resolve_exactly()
    {
        // Every listing of the apps 0 to 5, by a mask of its indices.
        let lists = |mask: u32, index: usize| {
            u32::try_from(index)
                .ok()
                .and_then(|index| mask.checked_shr(index))
                .is_some_and(|bit| bit & 1 == 1)
        };
        for mask in 0..64
        {
            let listed: Vec<usize> = (0..6).filter(|&index| lists(mask, index)).collect();
            let view = Resolvable {
                commands: mask & 1 == 1,
                apps: Some(&listed),
            };
            assert_eq!(view.command(), mask & 1 == 1);
            for index in 0..8
            {
                assert_eq!(
                    view.app(index),
                    index < 6 && lists(mask, index),
                    "{mask} {index}"
                );
            }
        }
        // Every seal of three entries over three executables.
        let paths: [&[u8]; 3] = [b"bin/a", b"bin/b", b"bin/c"];
        for first in paths
        {
            for second in paths
            {
                for third in paths
                {
                    let entries = [(&b"x"[..], first), (b"y", second), (b"z", third)];
                    for path in paths
                    {
                        let mut running = entries.iter().filter(|&&(_, exec)| exec == path);
                        let expected = match (running.next(), running.next())
                        {
                            (None, _) => Err(ByExec::Absent),
                            (Some(&(name, _)), None) => Ok(name),
                            (Some(_), Some(_)) => Err(ByExec::Ambiguous),
                        };
                        assert_eq!(by_exec(entries, path), expected);
                    }
                }
            }
        }
    }
}
