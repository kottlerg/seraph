// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/launch/mod.rs

//! What a launch view holds of the session namespace
//! (`services/viewd/docs/launch.md`, docs/filesystem-layout.md § Launch view):
//! the entries a launch names by their session paths, each checked against
//! the caller's view, the launched entry's asks and the job's ceiling.
//!
//! A view's [`Holdings`] are the root entries it holds, each read-write or
//! read-only, and whether it holds the whole namespace (`/`, the
//! `namespace` and `namespace:read` asks). [`ceiling`] reads a job's
//! ceiling from the paths the leader names when it starts the job, and
//! [`grant`] the holdings of a launched child from the paths its launcher
//! names. An entry a view does not hold is absent from it. Nothing here
//! makes a syscall.

use app_manifest::Ask;

/// A root entry of the session namespace a launch view may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry
{
    /// `/apps`, every app of the session's sets.
    Apps,
    /// `/commands`.
    Commands,
    /// `/files`, the owner's files.
    Files,
    /// `/settings/common`.
    SettingsCommon,
    /// `/system`, the operator option.
    System,
    /// `/programs`, for a leader that is not an app.
    Programs,
    /// `/temp`, the session's scratch.
    Temp,
    /// `/runtime`, the rendezvous tree.
    Runtime,
}

/// The count of [`Entry`] values.
pub const ENTRIES: usize = 8;

impl Entry
{
    /// Every entry, in the order a view's root lists them.
    pub const ALL: [Self; ENTRIES] = [
        Self::Apps,
        Self::Commands,
        Self::Files,
        Self::SettingsCommon,
        Self::System,
        Self::Programs,
        Self::Temp,
        Self::Runtime,
    ];

    /// The entry's session path below the root: its path without the
    /// leading `/`.
    #[must_use]
    pub const fn name(self) -> &'static [u8]
    {
        match self
        {
            Self::Apps => b"apps",
            Self::Commands => b"commands",
            Self::Files => b"files",
            Self::SettingsCommon => b"settings/common",
            Self::System => b"system",
            Self::Programs => b"programs",
            Self::Temp => b"temp",
            Self::Runtime => b"runtime",
        }
    }

    /// The entry's index in [`Self::ALL`].
    const fn index(self) -> usize
    {
        self as usize
    }
}

/// What a session path a launch names stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Named
{
    /// `/`: the whole namespace of the caller's view, less what no launch
    /// view holds (other apps' settings and containers).
    Root,
    /// One root entry.
    Entry(Entry),
}

/// The path `/`.
pub const ROOT_PATH: &[u8] = b"/";

/// What the session path `path` names; `None` for a path that names no
/// entry a launch can grant.
#[must_use]
pub fn named(path: &[u8]) -> Option<Named>
{
    if path == ROOT_PATH
    {
        return Some(Named::Root);
    }
    let below = path.strip_prefix(ROOT_PATH)?;
    Entry::ALL
        .into_iter()
        .find(|entry| entry.name() == below)
        .map(Named::Entry)
}

/// How a view holds an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access
{
    /// Walked, listed and read; nothing in it changed.
    ReadOnly,
    /// At every right the entry carries.
    ReadWrite,
}

/// What a session holds beyond the entries every session holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Session
{
    /// Owner storage: `/files` and `/settings/common`.
    pub owner: bool,
    /// `/system` (`viewd_labels::VIEW_SYSTEM`).
    pub system: bool,
    /// `/programs` (`viewd_labels::VIEW_PROGRAMS`).
    pub programs: bool,
}

/// The launched entry, as its manifest states it: its asks, and whether its
/// `compat` declares `tmp`.
#[derive(Clone, Copy, Debug)]
pub struct Launched<'s, 'a>
{
    /// The entry's asks.
    pub asks: &'s [Ask<'a>],
    /// `compat = tmp`.
    pub tmp: bool,
}

/// The root entries a view holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Holdings
{
    /// The whole namespace, `/`, when the view holds it.
    whole: Option<Access>,
    held: [Option<Access>; ENTRIES],
}

impl Holdings
{
    /// The session view of `session`, the leader's: the whole namespace and
    /// every entry the session holds, read-write.
    #[must_use]
    pub fn session(session: Session) -> Self
    {
        let Session {
            owner,
            system,
            programs,
        } = session;
        let mut held = Self {
            whole: Some(Access::ReadWrite),
            held: [None; ENTRIES],
        };
        for entry in Entry::ALL
        {
            let present = match entry
            {
                Entry::Files | Entry::SettingsCommon => owner,
                Entry::System => system,
                Entry::Programs => programs,
                Entry::Apps | Entry::Commands | Entry::Temp | Entry::Runtime => true,
            };
            if present
            {
                held.set(entry, Access::ReadWrite);
            }
        }
        held
    }

    /// How the view holds `entry`; `None` when it is absent.
    #[must_use]
    pub fn access(&self, entry: Entry) -> Option<Access>
    {
        self.held.get(entry.index()).copied().flatten()
    }

    /// How the view holds the whole namespace; `None` when it does not.
    #[must_use]
    pub const fn whole(&self) -> Option<Access>
    {
        self.whole
    }

    /// Whether the view holds what `named` names.
    #[must_use]
    pub fn holds(&self, named: Named) -> bool
    {
        match named
        {
            Named::Root => self.whole.is_some(),
            Named::Entry(entry) => self.access(entry).is_some(),
        }
    }

    /// Hold `entry` at `access`, or at the wider of it and how it is held.
    fn set(&mut self, entry: Entry, access: Access)
    {
        if let Some(slot) = self.held.get_mut(entry.index())
        {
            *slot = Some(slot.map_or(access, |held| held.max(access)));
        }
    }
}

/// Why a launch's or a job's paths are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal<'a>
{
    /// The path names no entry a launch can grant.
    Unknown(&'a [u8]),
    /// The caller's view does not hold the path.
    NotInView(&'a [u8]),
    /// No ask of the launched entry covers the path.
    NotAsked(&'a [u8]),
    /// The path lies beyond the job's ceiling.
    BeyondCeiling(&'a [u8]),
}

/// The ceiling of a job whose leader names `paths`, the leader's view being
/// `leader`: each path named, at the access the leader holds it. A path that
/// names no grantable entry, or one the leader does not hold, refuses the
/// ceiling.
///
/// # Errors
///
/// The first path's [`Refusal::Unknown`] or [`Refusal::NotInView`].
pub fn ceiling<'a>(
    paths: impl IntoIterator<Item = &'a [u8]>,
    leader: &Holdings,
) -> Result<Holdings, Refusal<'a>>
{
    let mut held = Holdings::default();
    for path in paths
    {
        let what = named(path).ok_or(Refusal::Unknown(path))?;
        if !leader.holds(what)
        {
            return Err(Refusal::NotInView(path));
        }
        match what
        {
            Named::Root =>
            {
                held.whole = leader.whole;
                for entry in Entry::ALL
                {
                    if let Some(access) = leader.access(entry)
                    {
                        held.set(entry, access);
                    }
                }
            }
            Named::Entry(entry) =>
            {
                if let Some(access) = leader.access(entry)
                {
                    held.set(entry, access);
                }
            }
        }
    }
    Ok(held)
}

/// What a launched child holds: its holdings, and whether it holds `/tmp`,
/// the same node as `/temp` at a second name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Grant
{
    /// The root entries granted.
    pub holdings: Holdings,
    /// `/tmp`: held when `/temp` is and the entry's `compat` declares
    /// `tmp`.
    pub tmp: bool,
}

/// The access the asks `asks` grant `named` at; `None` when none covers
/// it. An entry's own ask grants it read-write; `namespace` covers `/`
/// and every entry read-write, `namespace:read` read-only.
fn asked(asks: &[Ask<'_>], named: Named) -> Option<Access>
{
    let own = |ask: &Ask<'_>| match (ask, named)
    {
        (Ask::Files, Named::Entry(Entry::Files))
        | (Ask::Commands, Named::Entry(Entry::Commands))
        | (Ask::Home, Named::Entry(Entry::SettingsCommon))
        | (Ask::Temp, Named::Entry(Entry::Temp))
        | (Ask::Runtime, Named::Entry(Entry::Runtime))
        | (Ask::Namespace, _) => Some(Access::ReadWrite),
        (Ask::NamespaceRead, _) => Some(Access::ReadOnly),
        _ => None,
    };
    asks.iter().filter_map(own).max()
}

/// The grant of a child whose entry is `launched`, launched by a caller
/// whose view is `caller` in a job whose ceiling is `ceiling`, naming the
/// session paths `paths`.
///
/// Each path must name a grantable entry, lie in the caller's view, be
/// covered by an ask, and lie within the ceiling; it is granted at the
/// narrowest of the caller's access, the ask's and the ceiling's. `/`
/// grants every entry the caller holds within the ceiling. Until the
/// default rules are built (#2155), every named ask within the ceiling is
/// granted: no rule withholds one, and none is referred.
///
/// # Errors
///
/// The first path's [`Refusal`], in the order of the checks above.
pub fn grant<'a>(
    launched: Launched<'_, '_>,
    paths: impl IntoIterator<Item = &'a [u8]>,
    caller: &Holdings,
    ceiling: &Holdings,
) -> Result<Grant, Refusal<'a>>
{
    let mut held = Holdings::default();
    for path in paths
    {
        let what = named(path).ok_or(Refusal::Unknown(path))?;
        if !caller.holds(what)
        {
            return Err(Refusal::NotInView(path));
        }
        let ask = asked(launched.asks, what).ok_or(Refusal::NotAsked(path))?;
        if !ceiling.holds(what)
        {
            return Err(Refusal::BeyondCeiling(path));
        }
        match what
        {
            Named::Root =>
            {
                let whole = narrowest([caller.whole, Some(ask), ceiling.whole]);
                held.whole = held.whole.max(whole);
                for entry in Entry::ALL
                {
                    let access =
                        narrowest([caller.access(entry), Some(ask), ceiling.access(entry)]);
                    if let Some(access) = access
                    {
                        held.set(entry, access);
                    }
                }
            }
            Named::Entry(entry) =>
            {
                let access = narrowest([caller.access(entry), Some(ask), ceiling.access(entry)]);
                if let Some(access) = access
                {
                    held.set(entry, access);
                }
            }
        }
    }
    Ok(Grant {
        tmp: launched.tmp && held.access(Entry::Temp).is_some(),
        holdings: held,
    })
}

/// The narrowest of `accesses`; `None` when any is `None`.
fn narrowest(accesses: [Option<Access>; 3]) -> Option<Access>
{
    accesses
        .into_iter()
        .try_fold(Access::ReadWrite, |narrow, access| {
            access.map(|access| narrow.min(access))
        })
}

#[cfg(test)]
mod tests;
