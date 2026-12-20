// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/launch/mod.rs

//! What a launch view holds of the session namespace
//! (`services/viewd/docs/launch.md`, docs/filesystem-layout.md § Launch view):
//! the entries a launch names by their session paths, each checked against
//! the caller's view, the launched entry's asks, the session's rules over
//! them (`crate::rules`) and the job's ceiling.
//!
//! A view's [`Holdings`] are the root entries and the session's volumes and
//! spaces it holds, each read-write or read-only, and whether it holds the whole
//! namespace (`/`, the `namespace` and `namespace:read` asks). [`ceiling`] reads a job's
//! ceiling from the paths the leader names when it starts the job, and
//! [`grant`] the holdings of a launched child from the paths its launcher
//! names: the entries, the `/apps/<identifier>` trees passed down the job,
//! and the child's own storage its entry declares ([`Own`]). [`cwd`] reads
//! the working directory a launch names. An entry a view does not hold is
//! absent from it. [`Lifetime`] counts the processes a launch view is
//! installed on and says what each end frees, and [`Observers`] the
//! observers bound on the event queue whose end is not received. Nothing
//! here makes a syscall.

use alloc::vec::Vec;

use app_manifest::{Ask, Declarations};
use objsig::enrol::Pin;

use crate::rules::{Rule, Rules};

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
    /// `/temp`, the session's scratch.
    Temp,
    /// `/runtime`, the rendezvous tree.
    Runtime,
}

/// The count of [`Entry`] values.
pub const ENTRIES: usize = 6;

impl Entry
{
    /// Every entry, in the order a view's root lists them.
    pub const ALL: [Self; ENTRIES] = [
        Self::Apps,
        Self::Commands,
        Self::Files,
        Self::SettingsCommon,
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
    /// `/volumes/<name>`: a volume of the session, by its name.
    Volume(&'a [u8]),
    /// `/spaces/<name>`: a space of the session, by its name.
    Space(&'a [u8]),
}

/// The path `/`.
pub const ROOT_PATH: &[u8] = b"/";

/// The name of `/self` in a view's root, the process's own entries at a
/// second name.
pub const SELF: &[u8] = b"self";

/// The name of `/scratch` in a view's root: the leader's scratch in the
/// session view, and its job's in a launch view.
pub const SCRATCH: &[u8] = b"scratch";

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
        b"volumes" => Some(Named::Volume(name)),
        b"spaces" => Some(Named::Space(name)),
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
    /// The count of spaces the session holds (`viewd_labels::SPACES`), each
    /// at its index below it.
    pub spaces: usize,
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
/// which apps' trees its view holds, the session's volumes and spaces, its job's
/// ceiling, and the rules the launch applies: the stricter of the child's
/// and those of every identity on the job's creation path.
#[derive(Clone, Copy)]
pub struct Launcher<'c>
{
    /// What the session holds.
    pub session: Session,
    /// The root entries and the volumes the launcher's view holds.
    pub holdings: &'c Holdings,
    /// Whether the launcher's view holds `/apps/<identifier>`.
    pub holds_app: &'c dyn Fn(&[u8]) -> bool,
    /// The index of the session's volume of a name, when one is placed.
    pub volume: &'c dyn Fn(&[u8]) -> Option<usize>,
    /// The index of the session's space of a name, when it holds one.
    pub space: &'c dyn Fn(&[u8]) -> Option<usize>,
    /// The job's ceiling.
    pub ceiling: &'c Holdings,
    /// The rules over the launched entry's asks.
    pub rules: &'c Rules,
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

/// The most volumes [`Holdings`] record: a volume is a bit of a word, by
/// its index in the session's volumes.
pub const VOLUMES_HELD_MAX: usize = u64::BITS as usize;

/// The most spaces [`Holdings`] record: a space is a bit of a word, by its
/// index in the session's spaces.
pub const SPACES_HELD_MAX: usize = u64::BITS as usize;

/// The index of the session's volume, and of its space, of a name: the
/// lookups a path or an ask of either is read by.
#[derive(Clone, Copy)]
pub struct Placed<'c>
{
    /// The index of the session's volume of a name, when one is placed.
    pub volume: &'c dyn Fn(&[u8]) -> Option<usize>,
    /// The index of the session's space of a name, when it holds one.
    pub space: &'c dyn Fn(&[u8]) -> Option<usize>,
}

/// A part of the session namespace that [`Holdings`] record: the whole
/// namespace, a root entry, or a volume or a space by its index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part
{
    /// `/`.
    Root,
    /// A root entry.
    Entry(Entry),
    /// `/volumes/<name>`, the session's volume at this index.
    Volume(usize),
    /// `/spaces/<name>`, the session's space at this index.
    Space(usize),
}

/// The part `what`, named by `path`, names; `None` for an app's tree or
/// its own storage, which no holdings record.
///
/// # Errors
///
/// [`Refusal::NotInView`] for a volume the session has not placed, and a
/// space it does not hold.
fn part_of<'a>(
    what: Named<'_>,
    path: &'a [u8],
    placed: Placed<'_>,
) -> Result<Option<Part>, Refusal<'a>>
{
    Ok(match what
    {
        Named::Root => Some(Part::Root),
        Named::Entry(entry) => Some(Part::Entry(entry)),
        Named::Volume(name) =>
        {
            let index = (placed.volume)(name)
                .filter(|&index| index < VOLUMES_HELD_MAX)
                .ok_or(Refusal::NotInView(path))?;
            Some(Part::Volume(index))
        }
        Named::Space(name) =>
        {
            let index = (placed.space)(name)
                .filter(|&index| index < SPACES_HELD_MAX)
                .ok_or(Refusal::NotInView(path))?;
            Some(Part::Space(index))
        }
        Named::App(_) | Named::Declared(..) => None,
    })
}

/// The root entries and the session's volumes and spaces a view holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Holdings
{
    /// The whole namespace, `/`, when the view holds it.
    whole: Option<Access>,
    held: [Option<Access>; ENTRIES],
    /// The volumes held read-write, bit `i` the session's volume at index
    /// `i`.
    volumes_read_write: u64,
    /// The volumes held read-only; no bit is set in both masks.
    volumes_read_only: u64,
    /// The spaces held: read-write and read-only, bit `i` the session's
    /// space at index `i`, no bit in both.
    spaces: Masks,
}

/// The parts of one kind a view holds, bit `i` the part at index `i`:
/// read-write, and read-only, no bit set in both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Masks
{
    read_write: u64,
    read_only: u64,
}

impl Masks
{
    /// How bit `bit` is held.
    const fn access(self, bit: u64) -> Option<Access>
    {
        if self.read_write & bit != 0
        {
            Some(Access::ReadWrite)
        }
        else if self.read_only & bit != 0
        {
            Some(Access::ReadOnly)
        }
        else
        {
            None
        }
    }

    /// `other` held too, each at the wider of the two.
    const fn widen(&mut self, other: Self)
    {
        self.read_write |= other.read_write;
        self.read_only = (self.read_only | other.read_only) & !self.read_write;
    }

    /// Each held at the narrower of how it is held and `ask`.
    const fn at_most(self, ask: Access) -> Self
    {
        match ask
        {
            Access::ReadWrite => self,
            Access::ReadOnly => Self {
                read_write: 0,
                read_only: self.read_write | self.read_only,
            },
        }
    }

    /// Those `bound` holds too, each at the narrowest of how it is held,
    /// `ask` and how `bound` holds it.
    const fn within(self, ask: Access, bound: Self) -> Self
    {
        let asked = self.at_most(ask);
        let writable = asked.read_write & bound.read_write;
        let held = (asked.read_write | asked.read_only) & (bound.read_write | bound.read_only);
        Self {
            read_write: writable,
            read_only: held & !writable,
        }
    }

    /// The one bit at `index`, held at `access`; nothing past 64.
    const fn one(index: usize, access: Access) -> Self
    {
        let bit = if index < u64::BITS as usize
        {
            1 << index
        }
        else
        {
            0
        };
        match access
        {
            Access::ReadWrite => Self {
                read_write: bit,
                read_only: 0,
            },
            Access::ReadOnly => Self {
                read_write: 0,
                read_only: bit,
            },
        }
    }
}

impl Holdings
{
    /// The session view of `session`, the leader's: the whole namespace,
    /// every entry the session holds, every volume it places, and each space
    /// it holds and no other, read-write; a space's own root bounds it further
    /// (`services/viewd/docs/view.md` § Spaces). Volumes are placed after
    /// `INIT`, so every volume bit is held; the spaces are fixed at `INIT`.
    #[must_use]
    pub fn session(session: Session) -> Self
    {
        let Session { owner, spaces } = session;
        let spaces = u32::try_from(spaces)
            .ok()
            .and_then(|count| 1u64.checked_shl(count))
            .map_or(u64::MAX, |bit| bit.wrapping_sub(1));
        let mut held = Self {
            whole: Some(Access::ReadWrite),
            held: [None; ENTRIES],
            volumes_read_write: u64::MAX,
            volumes_read_only: 0,
            spaces: Masks {
                read_write: spaces,
                read_only: 0,
            },
        };
        for entry in Entry::ALL
        {
            let present = match entry
            {
                Entry::Files | Entry::SettingsCommon => owner,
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

    /// How the view holds the session's volume at `index`; `None` when it
    /// is absent.
    #[must_use]
    pub const fn volume(&self, index: usize) -> Option<Access>
    {
        let Some(bit) = volume_bit(index)
        else
        {
            return None;
        };
        if self.volumes_read_write & bit != 0
        {
            Some(Access::ReadWrite)
        }
        else if self.volumes_read_only & bit != 0
        {
            Some(Access::ReadOnly)
        }
        else
        {
            None
        }
    }

    /// How the view holds the session's space at `index`; `None` when it
    /// is absent.
    #[must_use]
    pub const fn space(&self, index: usize) -> Option<Access>
    {
        if index < SPACES_HELD_MAX
        {
            self.spaces.access(1 << index)
        }
        else
        {
            None
        }
    }

    /// The spaces the view holds, read-write and read-only, bit `i` the
    /// session's space at index `i`; no bit is set in both.
    #[must_use]
    pub const fn spaces(&self) -> (u64, u64)
    {
        (self.spaces.read_write, self.spaces.read_only)
    }

    /// Whether the view holds any space.
    #[must_use]
    pub const fn holds_spaces(&self) -> bool
    {
        self.spaces.read_write | self.spaces.read_only != 0
    }

    /// The volumes the view holds, read-write and read-only, bit `i` the
    /// session's volume at index `i`; no bit is set in both.
    #[must_use]
    pub const fn volumes(&self) -> (u64, u64)
    {
        (self.volumes_read_write, self.volumes_read_only)
    }

    /// Whether the view holds nothing: no entry, no volume, no space and not
    /// the whole namespace.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.whole.is_none()
            && self.held.iter().all(Option::is_none)
            && self.volumes_read_write | self.volumes_read_only == 0
            && !self.holds_spaces()
    }

    /// How the view holds the whole namespace; `None` when it does not.
    #[must_use]
    pub const fn whole(&self) -> Option<Access>
    {
        self.whole
    }

    /// How the view holds `part`; `None` when it does not.
    fn access_of(&self, part: Part) -> Option<Access>
    {
        match part
        {
            Part::Root => self.whole,
            Part::Entry(entry) => self.access(entry),
            Part::Volume(index) => self.volume(index),
            Part::Space(index) => self.space(index),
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

    /// Hold the volumes `read_write` read-write and `read_only` read-only,
    /// each at the wider of that and how it is held.
    const fn set_volumes(&mut self, read_write: u64, read_only: u64)
    {
        self.volumes_read_write |= read_write;
        self.volumes_read_only = (self.volumes_read_only | read_only) & !self.volumes_read_write;
    }

    /// Hold `part` at `access`, or at the wider of it and how it is held;
    /// `/` holds the whole namespace alone, not its entries.
    fn widen(&mut self, part: Part, access: Access)
    {
        match part
        {
            Part::Root => self.whole = self.whole.max(Some(access)),
            Part::Entry(entry) => self.set(entry, access),
            Part::Volume(index) =>
            {
                let bit = volume_bit(index).unwrap_or(0);
                match access
                {
                    Access::ReadWrite => self.set_volumes(bit, 0),
                    Access::ReadOnly => self.set_volumes(0, bit),
                }
            }
            Part::Space(index) => self.spaces.widen(Masks::one(index, access)),
        }
    }

    /// The volumes held that `bound` holds too, each at the narrowest of
    /// how it is held, `ask` and how `bound` holds it: the read-write and
    /// the read-only masks.
    const fn volumes_within(&self, ask: Access, bound: &Self) -> (u64, u64)
    {
        let (read_write, read_only) = self.volumes_at_most(ask);
        let writable = read_write & bound.volumes_read_write;
        let held = (read_write | read_only) & (bound.volumes_read_write | bound.volumes_read_only);
        (writable, held & !writable)
    }

    /// The volumes held, each at the narrower of how it is held and
    /// `ask`: the read-write and the read-only masks.
    const fn volumes_at_most(&self, ask: Access) -> (u64, u64)
    {
        let any = self.volumes_read_write | self.volumes_read_only;
        match ask
        {
            Access::ReadWrite => (self.volumes_read_write, self.volumes_read_only),
            Access::ReadOnly => (0, any),
        }
    }
}

/// The bit of the volume at `index` in a [`Holdings`]' masks; `None` past
/// [`VOLUMES_HELD_MAX`].
const fn volume_bit(index: usize) -> Option<u64>
{
    if index < VOLUMES_HELD_MAX
    {
        Some(1 << index)
    }
    else
    {
        None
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
    /// The path names an app's own storage the launched entry does not
    /// declare: another app's, or a declaration its manifest does not make.
    NotDeclared(&'a [u8]),
}

/// The ceiling of a job whose leader names `paths`, the leader's view being
/// `leader` and `placed` the indexes of the session's volumes and spaces
/// by name: each path named, at the access the leader holds it, `/` taking
/// every entry, volume and space the leader holds, volumes placed later
/// included. A path that names no root entry, volume or space, a volume not
/// placed, a space the session does not hold, or one the leader does not
/// hold, refuses the ceiling: an app's tree passes down a job
/// whatever its ceiling, and an app's own storage is its entries'
/// declaration, never a grant.
///
/// # Errors
///
/// The first path's [`Refusal::Unknown`] or [`Refusal::NotInView`].
pub fn ceiling<'a>(
    paths: impl IntoIterator<Item = &'a [u8]>,
    leader: &Holdings,
    placed: Placed<'_>,
) -> Result<Holdings, Refusal<'a>>
{
    let mut held = Holdings::default();
    for path in paths
    {
        let what = named(path).ok_or(Refusal::Unknown(path))?;
        let part = part_of(what, path, placed)?.ok_or(Refusal::Unknown(path))?;
        let access = leader.access_of(part).ok_or(Refusal::NotInView(path))?;
        held.widen(part, access);
        if part == Part::Root
        {
            for entry in Entry::ALL
            {
                if let Some(access) = leader.access(entry)
                {
                    held.set(entry, access);
                }
            }
            held.set_volumes(leader.volumes_read_write, leader.volumes_read_only);
            held.spaces.widen(leader.spaces);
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

/// A launch's grant, the identifiers of the `/apps/<identifier>` trees its
/// launcher passes, in the order it names them, and the entries it refers to
/// the leader.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Composed<'a>
{
    /// What the child holds.
    pub grant: Grant,
    /// The apps whose trees the launcher passes.
    pub passed: Vec<&'a [u8]>,
    /// The entries named beyond the job's ceiling, or covered only by an
    /// ask the rules leave to consent, each at the narrower of the caller's
    /// access and the ask's: the launch is referred to the leader when any is (`services/viewd/docs/launch.md` § Referrals).
    pub referred: Holdings,
}

/// What a launch grants beside the paths it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grants
{
    /// The paths it names alone.
    Named,
    /// The paths it names, and each of the launched entry's own path asks
    /// whose part the caller's view holds (`viewd_labels::LAUNCH_ASKS`).
    NamedAndAsks,
}

/// The part of the session namespace the ask `ask` names, and the access
/// it asks for there: `namespace` the whole namespace read-write,
/// `namespace:read` read-only, and an entry's own ask, as
/// `volume:<name>` its volume and `space:<name>` its space, read-write, as
/// [`asked`] grants them. `None` for an ask that names no part a launch
/// grants (`designated`, `pty`, a named capability), for a volume the
/// session has not placed and for a space it does not hold.
fn ask_part(ask: &Ask<'_>, placed: Placed<'_>) -> Option<(Part, Access)>
{
    let entry = |entry| Some((Part::Entry(entry), Access::ReadWrite));
    match *ask
    {
        Ask::Files => entry(Entry::Files),
        Ask::Commands => entry(Entry::Commands),
        Ask::Home => entry(Entry::SettingsCommon),
        Ask::Temp => entry(Entry::Temp),
        Ask::Runtime => entry(Entry::Runtime),
        Ask::Namespace => Some((Part::Root, Access::ReadWrite)),
        Ask::NamespaceRead => Some((Part::Root, Access::ReadOnly)),
        Ask::Volume(name) => (placed.volume)(name)
            .filter(|&index| index < VOLUMES_HELD_MAX)
            .map(|index| (Part::Volume(index), Access::ReadWrite)),
        Ask::Space(name) => (placed.space)(name)
            .filter(|&index| index < SPACES_HELD_MAX)
            .map(|index| (Part::Space(index), Access::ReadWrite)),
        Ask::Designated | Ask::Pty | Ask::Capability(_) => None,
    }
}

/// The access the asks `asks` cover `named` at, and the rule the launch
/// takes it under: the widest of the asks `rules` grant, else of those it
/// leaves to consent; `None` when no ask `rules` does not withhold covers
/// it. An entry's own ask covers it read-write, as `volume:<name>` does
/// `/volumes/<name>` and `space:<name>` `/spaces/<name>`; `namespace`
/// covers `/`, every entry, every volume and every space read-write,
/// `namespace:read` read-only.
fn asked(asks: &[Ask<'_>], named: Named<'_>, rules: &Rules) -> Option<(Access, Rule)>
{
    [Rule::Granted, Rule::OnConsent]
        .into_iter()
        .find_map(|rule| {
            let under = asks.iter().filter(|ask| rules.rule(ask) == rule);
            covers(under, named).map(|access| (access, rule))
        })
}

/// The widest access the asks `asks` cover `named` at; `None` when none
/// covers it.
fn covers<'s, 'a: 's>(asks: impl Iterator<Item = &'s Ask<'a>>, named: Named<'_>) -> Option<Access>
{
    let own = |ask: &Ask<'_>| match (ask, named)
    {
        (Ask::Volume(asked), Named::Volume(name)) | (Ask::Space(asked), Named::Space(name))
            if *asked == name =>
        {
            Some(Access::ReadWrite)
        }
        (Ask::Files, Named::Entry(Entry::Files))
        | (Ask::Commands, Named::Entry(Entry::Commands))
        | (Ask::Home, Named::Entry(Entry::SettingsCommon))
        | (Ask::Temp, Named::Entry(Entry::Temp))
        | (Ask::Runtime, Named::Entry(Entry::Runtime))
        | (Ask::Namespace, _) => Some(Access::ReadWrite),
        (Ask::NamespaceRead, _) => Some(Access::ReadOnly),
        _ => None,
    };
    asks.filter_map(own).max()
}

/// The grant of a child whose entry is `launched`, launched by `from`
/// naming the session paths `paths`, and with [`Grants::NamedAndAsks`]
/// the entry's own path asks too.
///
/// Each path of a root entry or a volume must name a grantable entry or a
/// placed volume, lie in the caller's view and be covered by an ask the
/// launch's rules (`Launcher::rules`) do not withhold ([`asked`]). Covered
/// by an ask the rules grant, it is granted within the ceiling at the
/// narrowest of the caller's access, the ask's and the ceiling's, `/`
/// granting every entry and volume the caller holds within the ceiling, and
/// referred beyond it ([`Composed::referred`]) at the narrower of the
/// caller's access and the ask's, `/` referring the whole namespace and
/// every entry and volume the caller holds. Covered only by an ask the rules
/// leave to consent, it is referred so, within the ceiling or not. A
/// `/apps/<identifier>` the caller's view holds is passed, read-only,
/// whatever the ceiling. A path of an app's own storage is accepted only as
/// the child's own, declared: the child holds it by the declaration, named
/// or not.
///
/// With [`Grants::NamedAndAsks`], each of the entry's own asks that names a
/// part of the namespace ([`ask_part`]) and that the rules do not withhold
/// is then placed as a named path of that part is, at the ask's access and
/// under its rule, when the caller's view holds the part; one the caller's
/// view does not hold, and one the rules withhold, is absent from the grant,
/// never refused and never widened. A path the launch names keeps its
/// checks and refusals.
///
/// # Errors
///
/// The first named path's [`Refusal`], in the order of the checks above;
/// an ask never refuses.
pub fn grant<'a>(
    launched: Launched<'_, '_>,
    paths: impl IntoIterator<Item = &'a [u8]>,
    grants: Grants,
    from: Launcher<'_>,
) -> Result<Composed<'a>, Refusal<'a>>
{
    let Launcher {
        session,
        holdings: caller,
        holds_app,
        volume,
        space,
        ceiling,
        rules,
    } = from;
    let placed = Placed { volume, space };
    let own = Own::of(launched.declares, session);
    let mut held = Holdings::default();
    let mut referred = Holdings::default();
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
            Named::Root | Named::Entry(_) | Named::Volume(_) | Named::Space(_) =>
            {}
        }
        let Some(part) = part_of(what, path, placed)?
        else
        {
            continue;
        };
        let held_at = caller.access_of(part).ok_or(Refusal::NotInView(path))?;
        let (ask, rule) = asked(launched.asks, what, rules).ok_or(Refusal::NotAsked(path))?;
        place(
            part,
            (held_at, ask, rule),
            (caller, ceiling),
            (&mut held, &mut referred),
        );
    }
    if grants == Grants::NamedAndAsks
    {
        for asked in launched.asks
        {
            let rule = rules.rule(asked);
            let Some((part, ask)) = ask_part(asked, placed)
            else
            {
                continue;
            };
            // An ask whose part the caller's view does not hold is absent,
            // and so is one the rules withhold (`place`).
            if let Some(held_at) = caller.access_of(part)
            {
                place(
                    part,
                    (held_at, ask, rule),
                    (caller, ceiling),
                    (&mut held, &mut referred),
                );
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
        referred,
    })
}

/// What a server session's view holds (`viewd_labels::VIEW_SERVER`): the
/// holdings its leader's entry `launched` is composed to, and the names of
/// the volumes it asks for that a volume placed later is held at.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerView
{
    /// What the view holds.
    pub holdings: Holdings,
    /// The volumes the entry's `volume:<name>` asks the rules grant name,
    /// each held read-write once placed.
    pub volumes: Vec<Vec<u8>>,
}

impl ServerView
{
    /// Hold the session's volume `name`, placed at `index`, when the
    /// entry asks for it; whether it is held.
    pub fn place(&mut self, index: usize, name: &[u8]) -> bool
    {
        let Some(bit) = volume_bit(index)
        else
        {
            return false;
        };
        if self.volumes.iter().any(|asked| asked == name)
        {
            self.holdings.set_volumes(bit, 0);
        }
        self.holdings.volume(index).is_some()
    }
}

/// The view of a server session whose leader's entry is `launched`, in
/// `session`, under the rules `rules` and with the session's volumes and
/// spaces `placed` finds: the session namespace restricted to
/// the entry's own asks, as a launch from the session view with
/// [`Grants::NamedAndAsks`] and no path composes them, the whole session
/// its ceiling. An ask the rules leave to consent is withheld, not
/// referred: no person stands behind a server session to consent
/// (`docs/application-model.md` § Server preset). A `namespace` ask holds
/// every volume, placed or not, as the session view does.
#[must_use]
pub fn server_view(
    launched: Launched<'_, '_>,
    session: Session,
    rules: &Rules,
    placed: Placed<'_>,
) -> ServerView
{
    let whole = Holdings::session(session);
    let from = Launcher {
        session,
        holdings: &whole,
        holds_app: &|_| true,
        volume: placed.volume,
        space: placed.space,
        ceiling: &whole,
        rules,
    };
    // No path is named, so no refusal is possible; the referred part, the
    // asks left to consent, is dropped.
    let holdings = match grant(launched, [], Grants::NamedAndAsks, from)
    {
        Ok(composed) => composed.grant.holdings,
        Err(_) => Holdings::default(),
    };
    let volumes = launched
        .asks
        .iter()
        .filter_map(|ask| {
            if let Ask::Volume(name) = *ask
                && rules.rule(ask) == Rule::Granted
            {
                Some(name.to_vec())
            }
            else
            {
                None
            }
        })
        .collect();
    ServerView { holdings, volumes }
}

/// Place `part`, which the caller holds at `held_at` and an ask covers at
/// `ask` under `rule`: granted and within `ceiling`, into `held` at the
/// narrowest of the three, `/` with every entry, volume and space the
/// caller holds within the ceiling; granted beyond the ceiling, or left to
/// consent, into `referred` ([`refer`]); withheld, nowhere.
fn place(
    part: Part,
    (held_at, ask, rule): (Access, Access, Rule),
    (caller, ceiling): (&Holdings, &Holdings),
    (held, referred): (&mut Holdings, &mut Holdings),
)
{
    let within = match rule
    {
        Rule::Granted => ceiling.access_of(part),
        Rule::OnConsent => None,
        Rule::Withheld => return,
    };
    let Some(within) = within
    else
    {
        refer(referred, part, caller, ask);
        return;
    };
    held.widen(part, held_at.min(ask).min(within));
    if part == Part::Root
    {
        for entry in Entry::ALL
        {
            let access = narrowest([caller.access(entry), Some(ask), ceiling.access(entry)]);
            if let Some(access) = access
            {
                held.set(entry, access);
            }
        }
        let (read_write, read_only) = caller.volumes_within(ask, ceiling);
        held.set_volumes(read_write, read_only);
        held.spaces.widen(caller.spaces.within(ask, ceiling.spaces));
    }
}

/// Refer `part`, beyond the ceiling or under an ask on consent, into `referred`
/// at the narrower of `caller`'s access and `ask`: `/` refers every entry and
/// volume and space the caller holds with it.
fn refer(referred: &mut Holdings, part: Part, caller: &Holdings, ask: Access)
{
    if let Some(access) = caller.access_of(part)
    {
        referred.widen(part, access.min(ask));
    }
    if part == Part::Root
    {
        for entry in Entry::ALL
        {
            if let Some(access) = caller.access(entry)
            {
                referred.set(entry, access.min(ask));
            }
        }
        let (read_write, read_only) = caller.volumes_at_most(ask);
        referred.set_volumes(read_write, read_only);
        referred.spaces.widen(caller.spaces.at_most(ask));
    }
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
    /// The path lies under `/scratch` and the launcher is not in the child's
    /// job: the launcher's `/scratch` names another tree than the child's.
    OtherScratch,
}

/// Who launches a child, which decides whose `/scratch` the launcher
/// holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchedBy
{
    /// A process of the child's job, whose `/scratch` is the child's.
    Job,
    /// The job's leader, whose `/scratch` is the session's own.
    Leader,
}

/// The working directory `path` a launch by `by` names, below the
/// root of the child's view: empty for `/`. Whether the child's view holds
/// the path is the walk's to find.
///
/// # Errors
///
/// [`CwdRefusal`].
pub fn cwd(path: &[u8], by: LaunchedBy) -> Result<&[u8], CwdRefusal>
{
    let below = path.strip_prefix(ROOT_PATH).ok_or(CwdRefusal::Invalid)?;
    if below.is_empty()
    {
        return Ok(below);
    }
    let mut components = below.split(|&byte| byte == b'/');
    match components.clone().next()
    {
        Some(SELF) => return Err(CwdRefusal::UnderSelf),
        Some(SCRATCH) if by == LaunchedBy::Leader => return Err(CwdRefusal::OtherScratch),
        _ =>
        {}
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

/// How the bind of an observer a place was held for ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bind
{
    /// procmgr refused the bind, or the call was never made: no end is
    /// posted.
    Refused,
    /// procmgr bound the observer, or the call failed after it may have
    /// reached procmgr, which then posts the end: no call tells which, so
    /// the place is kept, for the session when procmgr did not bind it.
    Bound,
}

/// The observers the view service has bound on its event queue, or may
/// have bound, whose end it has not received, of at most the queue's
/// entries. procmgr posts such an observer its end alone, one entry in its
/// life (services/procmgr/docs/ipc-interface.md § Label 44), so a queue of
/// that many entries never refuses a post. An observer holds its place from
/// before its bind until its end is received, whether its view lives or
/// not: one whose view was freed first, as a launch's refused after its
/// bind, is posted its end all the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observers
{
    held: u32,
    max: u32,
}

impl Observers
{
    /// None held, of at most `max`.
    #[must_use]
    pub const fn new(max: u32) -> Self
    {
        Self { held: 0, max }
    }

    /// Hold a place for an observer about to be bound: `false`, and none
    /// held, when `max` are held; the launch is then refused `LIMIT`.
    #[must_use]
    pub const fn hold(&mut self) -> bool
    {
        if self.held >= self.max
        {
            return false;
        }
        self.held = self.held.saturating_add(1);
        true
    }

    /// The bind a place was held for ended as `bind`: a refused bind frees
    /// the place, and a bind that took, or may have taken, keeps it until
    /// the observer's end is received ([`Self::received`]).
    pub const fn bound(&mut self, bind: Bind)
    {
        match bind
        {
            Bind::Refused => self.release(),
            Bind::Bound =>
            {}
        }
    }

    /// An end posted to an observer was received, for the view whose
    /// lifetime `view` holds with the end as its post reads, `None` when
    /// the view was freed first or the tag names none: the observer's place
    /// is free, and what the end frees of the view.
    pub const fn received(&mut self, view: Option<(&mut Lifetime, Posted)>) -> Freed
    {
        self.release();
        match view
        {
            Some((lifetime, posted)) => lifetime.ended(posted),
            None => Freed::Nothing,
        }
    }

    /// One place is free.
    const fn release(&mut self)
    {
        self.held = self.held.saturating_sub(1);
    }

    /// The observers held.
    #[must_use]
    pub const fn held(&self) -> u32
    {
        self.held
    }
}

#[cfg(test)]
mod tests;
