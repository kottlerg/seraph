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
//! names: the entries, the `/apps/<identifier>` trees passed down the job,
//! and the child's own storage its entry declares ([`Own`]). [`cwd`] reads
//! the working directory a launch names. An entry a view does not hold is
//! absent from it. [`Lifetime`] counts the processes a launch view is
//! installed on and says what each end frees. Nothing here makes a syscall.

use alloc::vec::Vec;

use app_manifest::{Ask, Declarations};
use objsig::enrol::Pin;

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

/// A part of an app's own storage its entries declare
/// (docs/application-model.md § Asks and declarations).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Declaration
{
    /// `settings`: `/settings/<own id>`.
    Settings,
    /// `storage`: the container, `/containers/<own id>`.
    Storage,
}

/// What a session path a launch names stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Named<'a>
{
    /// `/`: the whole namespace of the caller's view, less what no launch
    /// view holds (other apps' settings and containers).
    Root,
    /// One root entry.
    Entry(Entry),
    /// `/apps/<identifier>`: an app's tree, passed down the job.
    App(&'a [u8]),
    /// `/settings/<identifier>` or `/containers/<identifier>`: an app's own
    /// storage, which only the app's own entries hold, by declaring it.
    Declared(Declaration, &'a [u8]),
}

/// The path `/`.
pub const ROOT_PATH: &[u8] = b"/";

/// The name of `/self` in a view's root, the process's own entries at a
/// second name.
pub const SELF: &[u8] = b"self";

/// What the session path `path` names; `None` for a path that names no
/// entry a launch can grant.
#[must_use]
pub fn named(path: &[u8]) -> Option<Named<'_>>
{
    if path == ROOT_PATH
    {
        return Some(Named::Root);
    }
    let below = path.strip_prefix(ROOT_PATH)?;
    if let Some(entry) = Entry::ALL.into_iter().find(|entry| entry.name() == below)
    {
        return Some(Named::Entry(entry));
    }
    let slash = below.iter().position(|&byte| byte == b'/')?;
    let (top, name) = (below.get(..slash)?, below.get(slash.saturating_add(1)..)?);
    if name.is_empty() || name.contains(&b'/')
    {
        return None;
    }
    match top
    {
        b"apps" => Some(Named::App(name)),
        b"settings" => Some(Named::Declared(Declaration::Settings, name)),
        b"containers" => Some(Named::Declared(Declaration::Storage, name)),
        _ => None,
    }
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

/// The launched entry, as its manifest states it: its app's identifier, its
/// asks, its declarations, and whether its `compat` declares `tmp`.
#[derive(Clone, Copy, Debug)]
pub struct Launched<'s, 'a>
{
    /// The identifier of the entry's app.
    pub identifier: &'s [u8],
    /// The entry's asks.
    pub asks: &'s [Ask<'a>],
    /// What the entry declares of its app's own storage.
    pub declares: Declarations,
    /// `compat = tmp`.
    pub tmp: bool,
}

/// What a launch reads of its launcher: its session, its view's holdings,
/// which apps' trees its view holds, and its job's ceiling.
#[derive(Clone, Copy)]
pub struct Launcher<'c>
{
    /// What the session holds.
    pub session: Session,
    /// The root entries the launcher's view holds.
    pub holdings: &'c Holdings,
    /// Whether the launcher's view holds `/apps/<identifier>`.
    pub holds_app: &'c dyn Fn(&[u8]) -> bool,
    /// The job's ceiling.
    pub ceiling: &'c Holdings,
}

/// The app's own storage a view holds, as its entry declares it, in a
/// session that holds owner storage: `/settings/<own id>` and
/// `/self/settings` for `settings`; `/containers/<own id>`,
/// `/self/state`, `/self/cache` and the app's groups for `storage`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Own
{
    /// `settings`.
    pub settings: bool,
    /// `storage`.
    pub storage: bool,
}

impl Own
{
    /// What `declares` holds in `session`: nothing in a session without
    /// owner storage.
    #[must_use]
    pub const fn of(declares: Declarations, session: Session) -> Self
    {
        Self {
            settings: session.owner && declares.settings,
            storage: session.owner && declares.storage,
        }
    }

    /// Whether it holds `declaration`.
    #[must_use]
    pub const fn holds(self, declaration: Declaration) -> bool
    {
        match declaration
        {
            Declaration::Settings => self.settings,
            Declaration::Storage => self.storage,
        }
    }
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

    /// Whether the view holds the root entry or the whole namespace
    /// `named` names; `false` for an app's tree or its own storage, which
    /// no holdings record.
    #[must_use]
    pub fn holds(&self, named: Named<'_>) -> bool
    {
        match named
        {
            Named::Root => self.whole.is_some(),
            Named::Entry(entry) => self.access(entry).is_some(),
            Named::App(_) | Named::Declared(..) => false,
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
    /// The path names an app's own storage the launched entry does not
    /// declare: another app's, or a declaration its manifest does not make.
    NotDeclared(&'a [u8]),
}

/// The ceiling of a job whose leader names `paths`, the leader's view being
/// `leader`: each path named, at the access the leader holds it. A path that
/// names no root entry, or one the leader does not hold, refuses the
/// ceiling: an app's tree passes down a job whatever its ceiling, and an
/// app's own storage is its entries' declaration, never a grant.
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
        if matches!(what, Named::App(_) | Named::Declared(..))
        {
            return Err(Refusal::Unknown(path));
        }
        if !leader.holds(what)
        {
            return Err(Refusal::NotInView(path));
        }
        match what
        {
            Named::App(_) | Named::Declared(..) =>
            {}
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

/// What a launched child holds: its holdings, whether it holds `/tmp`, the
/// same node as `/temp` at a second name, and its own storage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Grant
{
    /// The root entries granted.
    pub holdings: Holdings,
    /// `/tmp`: held when `/temp` is and the entry's `compat` declares
    /// `tmp`.
    pub tmp: bool,
    /// The app's own storage, by its entry's declarations.
    pub own: Own,
}

/// A launch's grant, and the identifiers of the `/apps/<identifier>` trees
/// its launcher passes, in the order it names them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Composed<'a>
{
    /// What the child holds.
    pub grant: Grant,
    /// The apps whose trees the launcher passes.
    pub passed: Vec<&'a [u8]>,
}

/// The access the asks `asks` grant `named` at; `None` when none covers
/// it. An entry's own ask grants it read-write; `namespace` covers `/`
/// and every entry read-write, `namespace:read` read-only.
fn asked(asks: &[Ask<'_>], named: Named<'_>) -> Option<Access>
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

/// The grant of a child whose entry is `launched`, launched by `from`
/// naming the session paths `paths`.
///
/// Each path of a root entry must name a grantable entry, lie in the
/// caller's view, be covered by an ask, and lie within the ceiling; it is
/// granted at the narrowest of the caller's access, the ask's and the
/// ceiling's. `/` grants every entry the caller holds within the ceiling.
/// Until the default rules are built (#2155), every named ask within the
/// ceiling is granted: no rule withholds one, and none is referred. A
/// `/apps/<identifier>` the caller's view holds is passed, read-only,
/// whatever the ceiling. A path of an app's own storage is accepted only as
/// the child's own, declared: the child holds it by the declaration, named
/// or not.
///
/// # Errors
///
/// The first path's [`Refusal`], in the order of the checks above.
pub fn grant<'a>(
    launched: Launched<'_, '_>,
    paths: impl IntoIterator<Item = &'a [u8]>,
    from: Launcher<'_>,
) -> Result<Composed<'a>, Refusal<'a>>
{
    let Launcher {
        session,
        holdings: caller,
        holds_app,
        ceiling,
    } = from;
    let own = Own::of(launched.declares, session);
    let mut held = Holdings::default();
    let mut passed = Vec::new();
    for path in paths
    {
        let what = named(path).ok_or(Refusal::Unknown(path))?;
        match what
        {
            Named::App(identifier) if holds_app(identifier) =>
            {
                passed.push(identifier);
                continue;
            }
            Named::App(_) => return Err(Refusal::NotInView(path)),
            Named::Declared(declaration, identifier)
                if identifier == launched.identifier && own.holds(declaration) =>
            {
                continue;
            }
            Named::Declared(..) => return Err(Refusal::NotDeclared(path)),
            Named::Root | Named::Entry(_) =>
            {}
        }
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
            Named::App(_) | Named::Declared(..) =>
            {}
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
    Ok(Composed {
        grant: Grant {
            tmp: launched.tmp && held.access(Entry::Temp).is_some(),
            holdings: held,
            own,
        },
        passed,
    })
}

/// Why a launch's working directory is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CwdRefusal
{
    /// The path is not absolute, or holds an empty component, `.`, `..`, or
    /// one longer than [`crate::NAME_MAX`].
    Invalid,
    /// The path lies under `/self`, which names another tree in each
    /// process: the runtime names it by its session path.
    UnderSelf,
}

/// The working directory `path` a launch names, below the root of the
/// child's view: empty for `/`. Whether the child's view holds it is the
/// walk's to find.
///
/// # Errors
///
/// [`CwdRefusal`].
pub fn cwd(path: &[u8]) -> Result<&[u8], CwdRefusal>
{
    let below = path.strip_prefix(ROOT_PATH).ok_or(CwdRefusal::Invalid)?;
    if below.is_empty()
    {
        return Ok(below);
    }
    let mut components = below.split(|&byte| byte == b'/');
    if components.clone().next() == Some(SELF)
    {
        return Err(CwdRefusal::UnderSelf);
    }
    let invalid = components.any(|component| {
        component.is_empty()
            || component == b"."
            || component == b".."
            || component.len() > crate::NAME_MAX
            || component.contains(&0)
    });
    if invalid
    {
        return Err(CwdRefusal::Invalid);
    }
    Ok(below)
}

/// Groups a session's views hold at once, the session's table of them
/// ([`Groups`]); a launch or an adopt whose app's groups do not fit is
/// refused `LIMIT` (docs/limits.md).
pub const GROUPS_HELD_MAX: usize = 256;

/// The groups a session's views hold, each a group name under the root
/// pin of the app whose entry holds it, at the index a view names it by:
/// one table for the session, so a group's storage is reached once however
/// many views hold it. A view holds only its own app's groups, all under
/// one pin, so `/groups/<group>` names one tree in a view. An entry is
/// never removed: a session holds at most [`GROUPS_HELD_MAX`].
#[derive(Debug, Default)]
pub struct Groups
{
    held: Vec<(Pin, Vec<u8>)>,
}

impl Groups
{
    /// No group.
    #[must_use]
    pub const fn new() -> Self
    {
        Self { held: Vec::new() }
    }

    /// The indexes of the groups `groups` under `pin`, in order, each
    /// added when the table does not hold it; `None`, and nothing added,
    /// when the new ones do not fit within [`GROUPS_HELD_MAX`].
    pub fn hold<'g>(
        &mut self,
        pin: &Pin,
        groups: impl Iterator<Item = &'g [u8]> + Clone,
    ) -> Option<Vec<usize>>
    {
        let added = groups
            .clone()
            .filter(|group| self.index(pin, group).is_none())
            .count();
        if self.held.len().saturating_add(added) > GROUPS_HELD_MAX
        {
            return None;
        }
        let mut indexes = Vec::new();
        for group in groups
        {
            let index = if let Some(index) = self.index(pin, group)
            {
                index
            }
            else
            {
                self.held.push((*pin, group.to_vec()));
                self.held.len().saturating_sub(1)
            };
            indexes.push(index);
        }
        Some(indexes)
    }

    /// The pin and the name of the group at `index`.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<(&Pin, &[u8])>
    {
        self.held
            .get(index)
            .map(|(pin, group)| (pin, group.as_slice()))
    }

    /// The index of `group` under `pin`, when the table holds it.
    fn index(&self, pin: &Pin, group: &[u8]) -> Option<usize>
    {
        self.held
            .iter()
            .position(|(held_pin, held)| held_pin == pin && held.as_slice() == group)
    }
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

/// What ends a launch view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ends
{
    /// Its job's end: the view of a job's first process, which procmgr
    /// observes through its job.
    WithJob,
    /// The end of its last process.
    WithProcess,
}

/// The end procmgr posted to a launch view's observers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Posted
{
    /// A job's end (`OBSERVE_CAUSE_JOB_ENDED`), posted to the view of the
    /// job's first process.
    JobEnded,
    /// One observed process's end.
    ProcessEnded,
}

/// The bit of an observer's correlator, above every serial, that marks a
/// same-app child's (`INHERIT_VIEW`): procmgr binds a child's observer to
/// its job when the child is a job's first process, and that job is not
/// necessarily its view's, so an end posted to it, a job's end included, is
/// one process's ([`posted`]). Only the observer of a job's first process,
/// which `LAUNCH_VIEW` binds, frees a job.
pub const INHERITED: u64 = 1 << 32;

/// The correlator of the observer of a child under the launch view
/// `serial`: the serial, with [`INHERITED`] for a same-app child
/// ([`Joined::Inherited`]).
#[must_use]
pub fn correlator(serial: u32, joined: Joined) -> u64
{
    match joined
    {
        Joined::Launched => u64::from(serial),
        Joined::Inherited => u64::from(serial) | INHERITED,
    }
}

/// How a child came under a launch view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Joined
{
    /// `LAUNCH_VIEW`, the view composed for it.
    Launched,
    /// `INHERIT_VIEW`, a same-app child under its creator's view.
    Inherited,
}

/// The launch view a post tagged `tag` is for, and the end it is, of
/// `cause` as procmgr's cause reads: an end posted to a same-app child's
/// observer ([`INHERITED`]) is one process's. `None` for a tag no
/// [`correlator`] makes.
#[must_use]
pub fn posted(tag: u64, cause: Posted) -> Option<(u32, Posted)>
{
    let serial = u32::try_from(tag & !INHERITED).ok()?;
    if tag & INHERITED == 0
    {
        Some((serial, cause))
    }
    else
    {
        Some((serial, Posted::ProcessEnded))
    }
}

/// What an end frees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freed
{
    /// Nothing: the view still has a process, or it ends with its job.
    Nothing,
    /// The view.
    View,
    /// The view's job, and every view in it.
    Job,
}

/// The processes a launch view is installed on and that have not ended,
/// and what ends it: the process it was launched for, and each same-app
/// child installed under it (`INHERIT_VIEW`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lifetime
{
    ends: Ends,
    processes: u32,
}

impl Lifetime
{
    /// The view of one launched process, ended at `ends`.
    #[must_use]
    pub const fn launched(ends: Ends) -> Self
    {
        Self { ends, processes: 1 }
    }

    /// The processes the view is installed on, or held for, that have not
    /// ended.
    #[must_use]
    pub const fn processes(&self) -> u32
    {
        self.processes
    }

    /// One more process is installed under the view.
    pub const fn inherit(&mut self)
    {
        self.processes = self.processes.saturating_add(1);
    }

    /// A process of the view ended, or one held for it is known never to be
    /// observed: the view of a job's first process lives on until its job
    /// ends, and any other is freed with its last process.
    pub const fn left(&mut self) -> Freed
    {
        self.processes = self.processes.saturating_sub(1);
        match self.ends
        {
            Ends::WithProcess if self.processes == 0 => Freed::View,
            Ends::WithProcess | Ends::WithJob => Freed::Nothing,
        }
    }

    /// procmgr posted an end to the view's observers: the job's end, posted
    /// to the view of the job's first process, frees the job, and any other
    /// is one process's ([`Self::left`]).
    pub const fn ended(&mut self, posted: Posted) -> Freed
    {
        match (self.ends, posted)
        {
            (Ends::WithJob, Posted::JobEnded) => Freed::Job,
            (Ends::WithJob | Ends::WithProcess, Posted::ProcessEnded)
            | (Ends::WithProcess, Posted::JobEnded) => self.left(),
        }
    }
}

#[cfg(test)]
mod tests;
