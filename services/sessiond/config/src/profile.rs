// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/profile.rs

//! The decoder of an image profile, `/system/config/profiles/<name>.profile`:
//! what a session of the profile runs, its memory, its restarts and its
//! grace (docs/session-supervision.md § Profiles). The profile's name is its
//! file's stem, of the name form ([`crate::value::is_name`]).
//!
//! [`decode`] walks the file's lines with [`step`], one line at a time
//! over a [`Fields`] record, then judges the rules that span keys with
//! [`finish`]. The keys, their values and defaults, and the refusals, are
//! formats document's § Image profiles
//! (services/sessiond/docs/configuration.md).

use ipc::log_labels::{OwnerId, Scope};
use svc_grammar::{Entry, MissingEquals};

use crate::value::{self, ListFault, tokens};
use crate::{Error, ErrorKind, at};

/// The most restarts a profile's `restart_limit` gives it in one boot.
///
/// Each restart of a server session is a new session sessiond builds (its
/// budget nodes, its leader's create); a server that needs more within one
/// boot is failing, and its spent limit holds it down until the next boot,
/// as a spent svcmgr restart budget holds a service.
pub const RESTART_LIMIT_MAX: u32 = 100;

/// The key that would carry an owner, which no profile carries: an image
/// profile's owner is derived from the profile (docs/session-supervision.md
/// § Profiles, Owners).
pub const OWNER_KEY: &str = "owner";

/// The image set, the set of a session whose profile names no `sets`
/// (docs/application-model.md § Discovery).
pub const IMAGE_SET: &str = "/system/config/apps.set";

/// The scope names a `trust` list takes, in the one order it takes them
/// (docs/signing.md § Showing scope).
pub const SCOPES: [&str; 3] = ["system", "machine", "owner"];

/// The most profiles a `log_scope` of `sessions` names: the owners a
/// session's read scope carries (`ipc::log_labels::LOG_SCOPE_OWNERS_MAX`),
/// one a profile.
pub const LOG_SCOPE_PROFILES_MAX: usize = ipc::log_labels::LOG_SCOPE_OWNERS_MAX;

/// The profile's keys, in the order of [`Fields::lines`].
pub const KEYS: [&str; 23] = [
    "leader",
    "preset",
    "start",
    "requires",
    "memory_max",
    "services_share",
    "restart_limit",
    "restart_backoff",
    "hangup_grace",
    "private_image",
    "debug_opt_out",
    "sets",
    crate::endpoints::ENDPOINTS_KEY,
    crate::endpoints::USES_KEY,
    "persist",
    "seeds",
    "on_exit",
    "trust",
    "unsealed",
    "endpoint_restart",
    "clients",
    "log_scope",
    "administration",
];

/// The index of each key in [`KEYS`].
pub(crate) mod key
{
    pub const LEADER: usize = 0;
    pub const PRESET: usize = 1;
    pub const START: usize = 2;
    pub const REQUIRES: usize = 3;
    pub const MEMORY_MAX: usize = 4;
    pub const SERVICES_SHARE: usize = 5;
    pub const RESTART_LIMIT: usize = 6;
    pub const RESTART_BACKOFF: usize = 7;
    pub const HANGUP_GRACE: usize = 8;
    pub const PRIVATE_IMAGE: usize = 9;
    pub const DEBUG_OPT_OUT: usize = 10;
    pub const SETS: usize = 11;
    pub const ENDPOINTS: usize = 12;
    pub const USES: usize = 13;
    pub const PERSIST: usize = 14;
    pub const SEEDS: usize = 15;
    pub const ON_EXIT: usize = 16;
    pub const TRUST: usize = 17;
    pub const UNSEALED: usize = 18;
    pub const ENDPOINT_RESTART: usize = 19;
    pub const CLIENTS: usize = 20;
    pub const LOG_SCOPE: usize = 21;
    pub const ADMINISTRATION: usize = 22;
}

/// What a session of the profile runs as its leader, `app <identifier>
/// <entry>`: the entry of the app the session's set names under the
/// identifier, created through `CREATE_FROM_APP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leader<'a>
{
    /// The app's identifier (`objsig::app::ident::is_identifier`).
    pub identifier: &'a str,
    /// The entry's name (`objsig::app::ident::is_entry_name`).
    pub entry: &'a str,
}

/// The profile's preset (docs/session-supervision.md § Sessions).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Preset
{
    /// `interactive`, the default: a person meets the session at an
    /// interface, or, started at boot, at none.
    #[default]
    Interactive,
    /// `server`: no person and no interface; sessiond starts the session at
    /// boot and restarts it within its limit.
    Server,
}

/// When a session of the profile starts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Start
{
    /// `open`, the default: when an interface image policy binds the
    /// profile to opens it.
    #[default]
    Open,
    /// `boot`: sessiond starts it at boot, after the sessions it requires.
    Boot,
}

/// Where the profile's sessions keep their owner's storage
/// (docs/session-supervision.md § Profiles).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Persist
{
    /// `owner`, the default: in the owner's directory under `/data/owners`,
    /// so no session starts while no mount is there.
    #[default]
    Owner,
    /// `none`: in memory, in the session's view, ending with the session;
    /// the session holds nothing under `/data/owners` and starts while
    /// nothing is mounted there.
    None,
}

/// What a restart of a server session does to the profile's endpoint
/// originals (docs/supervision.md § Restart Shapes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EndpointRestart
{
    /// `keep`, the default: a restart keeps the profile's endpoint
    /// originals, so a client's SEND reaches the next session.
    #[default]
    Keep,
    /// `revoke`: each end of the profile's session revokes the originals,
    /// ending every client's SEND, and the next session serves fresh ones,
    /// which a client takes by resolving its endpoint again through sessiond
    /// (docs/supervision.md § Restart Shapes).
    Revoke,
}

/// What sessiond does when a session's leader exits, beyond ending the
/// session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OnExit
{
    /// `end`, the default: nothing more.
    #[default]
    End,
    /// `shutdown`: power the system off with sessiond's `pwrmgr.shutdown`
    /// seed, which sessiond holds in the usertest image alone
    /// (`sessiond_labels::TEST_SEEDS_ARG`).
    Shutdown,
}

/// What of the machine a profile's sessions administer, its `administration`
/// (docs/session-supervision.md § Profiles): an interim gate until
/// administrator accounts are designed (#152).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Administration
{
    /// `none`, the default: nothing of the machine.
    #[default]
    None,
    /// `machine`: the session's view holds the crash-read capability, a
    /// read-only root on the whole of `/data/machine/crash`, every owner's
    /// cores, as the named capability `crashd.read`.
    Machine,
}

/// The trust scopes a profile's sessions accept, its `trust`
/// (docs/signing.md § Showing scope): the system scope always, since the
/// boot store verifies every process of every tree and no tree can be
/// denied it, and the machine and owner scopes as the list names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trust
{
    /// The machine scope: the roots of the `trust/` directory of the
    /// machine's provisioning statement.
    pub machine: bool,
    /// The owner scope: the roots of the session owner's `trust/`
    /// directory, which no session is given yet (#2172).
    pub owner: bool,
}

impl Trust
{
    /// An interactive profile's default: every scope.
    pub const INTERACTIVE: Self = Self {
        machine: true,
        owner: true,
    };
    /// A server profile's default: the system and machine scopes.
    pub const SERVER: Self = Self {
        machine: true,
        owner: false,
    };

    /// The default of a profile of the preset `preset` that sets no
    /// `trust`.
    #[must_use]
    pub const fn of_preset(preset: Preset) -> Self
    {
        match preset
        {
            Preset::Interactive => Self::INTERACTIVE,
            Preset::Server => Self::SERVER,
        }
    }
}

/// The log entries a reader of the profile's sessions is shown, its
/// `log_scope` (docs/session-supervision.md § Profiles): sessiond resolves
/// it to the session's read scope (`ipc::log_labels::Scope`) at each open of
/// the session's log endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogScope<'a>
{
    /// `own`, the default: the entries of the sessions of the session's
    /// owner.
    Own,
    /// `own+system`: those, and the system's.
    OwnSystem,
    /// `all`: every entry, those of a previous boot whose owner is not
    /// known among them.
    All,
    /// `sessions <profile>...`: the entries of the sessions of the owners of
    /// the profiles named, the validated list of 1 to
    /// [`LOG_SCOPE_PROFILES_MAX`] names, ascending.
    Sessions(&'a str),
}

impl<'a> LogScope<'a>
{
    /// The scope `value` names, a profile's validated `log_scope`, empty
    /// for `own`; `own`, the narrowest, for a value outside the key's form,
    /// which no decoded profile holds.
    #[must_use]
    pub fn of_value(value: &'a str) -> Self
    {
        log_scope(value).unwrap_or(Self::Own)
    }

    /// The read scope a session of this `log_scope` whose owner is `own` is
    /// opened with: `own`'s entries, with the system's for `own+system`,
    /// every entry for `all`, and for `sessions` the entries of the owner
    /// `owner_of` gives for each profile named, `None` for one sessiond
    /// holds no profile of, which adds no owner: the scope never reaches
    /// past what the profile names.
    pub fn read_scope(
        &self,
        own: OwnerId,
        mut owner_of: impl FnMut(&'a str) -> Option<OwnerId>,
    ) -> Scope
    {
        match self
        {
            Self::Own => Scope::new(&[own]).unwrap_or(Scope::NONE),
            Self::OwnSystem => Scope::new(&[own]).map_or(Scope::NONE, Scope::with_system),
            Self::All => Scope::ALL,
            Self::Sessions(_) =>
            {
                let mut owners = [OwnerId([0; 16]); LOG_SCOPE_PROFILES_MAX];
                let mut held = 0usize;
                for (slot, owner) in owners
                    .iter_mut()
                    .zip(self.profiles().filter_map(&mut owner_of))
                {
                    *slot = owner;
                    held = held.saturating_add(1);
                }
                Scope::new(owners.get(..held).unwrap_or_default()).unwrap_or(Scope::NONE)
            }
        }
    }

    /// The profiles a `sessions` scope names, ascending; none for the
    /// others.
    pub fn profiles(&self) -> impl Iterator<Item = &'a str>
    {
        tokens(match self
        {
            Self::Sessions(list) => list,
            Self::Own | Self::OwnSystem | Self::All => "",
        })
    }
}

/// A restarting profile's limit and backoff: a profile restarts when it
/// states both, `restart_limit` and `restart_backoff`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Restart
{
    /// Restarts in one boot, 1 to [`RESTART_LIMIT_MAX`].
    pub limit: u32,
    /// The wait before each restart, in milliseconds, 1 to
    /// [`crate::value::TIME_MAX_MS`].
    pub backoff_ms: u64,
}

/// A decoded image profile. Every field borrows the profile's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile<'a>
{
    /// The profile's name, its file's stem.
    pub name: &'a str,
    /// `leader`.
    pub leader: Leader<'a>,
    /// `preset`.
    pub preset: Preset,
    /// `start`.
    pub start: Start,
    /// `requires`, the validated list; empty when the key is absent.
    pub(crate) requires: &'a str,
    /// `memory_max` in bytes, the session node's max; `None` for `none`,
    /// the default: no max.
    pub memory_max: Option<u64>,
    /// `services_share` in bytes, the services node's max; `None` for
    /// `none`, the default.
    pub services_share: Option<u64>,
    /// `restart_limit` and `restart_backoff`; `None` when the profile sets
    /// neither and does not restart.
    pub restart: Option<Restart>,
    /// `hangup_grace` in milliseconds, default 0.
    pub hangup_grace_ms: u64,
    /// `private_image`, default no.
    pub private_image: bool,
    /// `debug_opt_out`, default yes: whether the session's processes may
    /// declare themselves undebuggable or core-less.
    pub debug_opt_out: bool,
    /// `unsealed`, default no: whether the session's tree carries procmgr's
    /// unsealed mark, under which a process of the session whose app
    /// entry's seal carries `runs-unsealed` may create agents from files no
    /// signature names (`CREATE_UNSEALED`); the session's leader never may.
    pub unsealed: bool,
    /// `sets`, the validated list of the install paths of the session's
    /// sets, in the profile's order; empty when the key is absent, for the
    /// image set alone ([`Profile::sets`]).
    pub(crate) sets: &'a str,
    /// `endpoints`, the validated list; empty when the key is absent.
    pub(crate) endpoints: &'a str,
    /// `uses`, the validated list; empty when the key is absent.
    pub(crate) uses: &'a str,
    /// `endpoint_restart`, default `keep`.
    pub endpoint_restart: EndpointRestart,
    /// `clients`, the validated list of the profiles of another owner the
    /// server admits to its endpoints; empty when the key is absent.
    pub(crate) clients: &'a str,
    /// `persist`, default `owner`.
    pub persist: Persist,
    /// `seeds`: the seeds of `sessiond_labels::TEST_SEEDS` the session's view
    /// service receives by name and grants to a launch whose grant names them,
    /// bit `i` for the seed at index `i`, never `pwrmgr.shutdown`'s; 0 when the
    /// key is absent.
    pub seeds: u8,
    /// `on_exit`, default `end`.
    pub on_exit: OnExit,
    /// `trust`, by default the preset's ([`Trust::of_preset`]).
    pub trust: Trust,
    /// `log_scope`, the validated value; empty when the key is absent, for
    /// `own` ([`Profile::log_scope`]).
    pub(crate) log_scope: &'a str,
    /// `administration`, default `none`.
    pub administration: Administration,
}

impl<'a> Profile<'a>
{
    /// The log entries a reader of the profile's sessions is shown: its
    /// `log_scope`, or `own` when the key is absent.
    #[must_use]
    pub fn log_scope(&self) -> LogScope<'a>
    {
        LogScope::of_value(self.log_scope)
    }

    /// The profile's `log_scope` as its text states it, empty when the key
    /// is absent, which [`LogScope::of_value`] reads back.
    #[must_use]
    pub const fn log_scope_value(&self) -> &'a str
    {
        self.log_scope
    }

    /// The install paths of the session's sets, in the profile's order:
    /// those `sets` names, or [`IMAGE_SET`] alone when the key is absent.
    pub fn sets(&self) -> impl Iterator<Item = &'a str>
    {
        tokens(
            if self.sets.is_empty()
            {
                IMAGE_SET
            }
            else
            {
                self.sets
            },
        )
    }

    /// The endpoints the profile's sessions serve, ascending by name; none
    /// when the key is absent.
    pub fn endpoints(&self) -> impl Iterator<Item = crate::endpoints::Declared<'a>>
    {
        crate::endpoints::declared_entries(self.endpoints)
    }

    /// The endpoints the profile's sessions are clients of, ascending by
    /// `<profile>:<endpoint>`; none when the key is absent.
    pub fn uses(&self) -> impl Iterator<Item = crate::endpoints::Used<'a>>
    {
        crate::endpoints::used_entries(self.uses)
    }

    /// Whether the profile names a test seed sessiond does not hold, `held`
    /// being bit `i` for each `sessiond_labels::TEST_SEEDS[i]` it holds: a seed
    /// its `seeds` gives the session's view service, or `pwrmgr.shutdown` for
    /// an `on_exit = shutdown`. sessiond refuses such a profile at load: only
    /// its usertest-image recipe seeds it with them.
    #[must_use]
    pub fn lacks_test_seeds(&self, held: u8) -> bool
    {
        let shutdown = u8::try_from(ipc::sessiond_labels::TEST_SEED_SHUTDOWN)
            .ok()
            .and_then(|index| 1u8.checked_shl(u32::from(index)))
            .unwrap_or(0);
        let needed = match self.on_exit
        {
            OnExit::End => self.seeds,
            OnExit::Shutdown => self.seeds | shutdown,
        };
        needed & !held != 0
    }

    /// The profiles `requires` names, ascending; none when the key is
    /// absent.
    pub fn requires(&self) -> impl Iterator<Item = &'a str>
    {
        tokens(self.requires)
    }

    /// The profiles `clients` names, ascending: the profiles of another
    /// owner the server admits to its endpoints; none when the key is
    /// absent.
    pub fn clients(&self) -> impl Iterator<Item = &'a str>
    {
        tokens(self.clients)
    }
}

/// The keys a profile's lines set so far: [`step`]'s state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fields<'a>
{
    /// The line that set each key of [`KEYS`], 0 while none has.
    pub lines: [usize; KEYS.len()],
    /// `leader`.
    pub leader: Option<Leader<'a>>,
    /// `preset`.
    pub preset: Preset,
    /// `start`.
    pub start: Start,
    /// `requires`, the validated list, or empty.
    pub requires: &'a str,
    /// `memory_max`, `None` for `none`.
    pub memory_max: Option<u64>,
    /// `services_share`, `None` for `none`.
    pub services_share: Option<u64>,
    /// `restart_limit`.
    pub restart_limit: Option<u32>,
    /// `restart_backoff`, in milliseconds.
    pub restart_backoff_ms: Option<u64>,
    /// `hangup_grace`, in milliseconds.
    pub hangup_grace_ms: u64,
    /// `private_image`.
    pub private_image: bool,
    /// `debug_opt_out`; `None` while no line has set it.
    pub debug_opt_out: Option<bool>,
    /// `unsealed`; `None` while no line has set it.
    pub unsealed: Option<bool>,
    /// `sets`, the validated list, or empty.
    pub sets: &'a str,
    /// `endpoints`, the validated list, or empty.
    pub endpoints: &'a str,
    /// `uses`, the validated list, or empty.
    pub uses: &'a str,
    /// `endpoint_restart`.
    pub endpoint_restart: EndpointRestart,
    /// `clients`, the validated list, or empty.
    pub clients: &'a str,
    /// `persist`.
    pub persist: Persist,
    /// `seeds`, bit `i` for `sessiond_labels::TEST_SEEDS[i]`.
    pub seeds: u8,
    /// `on_exit`.
    pub on_exit: OnExit,
    /// `trust`; `None` while no line has set it.
    pub trust: Option<Trust>,
    /// `log_scope`, the validated value, or empty.
    pub log_scope: &'a str,
    /// `administration`.
    pub administration: Administration,
}

/// Decode the profile `name` (its file's stem) from its file's `bytes`.
///
/// # Errors
/// The first [`Error`]: the name's, then the file's alphabet and length
/// ([`crate::text`]), then each line's in order ([`step`]), then the
/// rules that span keys ([`finish`]).
pub fn decode<'a>(name: &'a [u8], bytes: &'a [u8]) -> Result<Profile<'a>, Error>
{
    let (name, fields) = decode_fields(name, bytes)?;
    finish(name, &fields)
}

/// The name `name` (a profile file's stem) as text, and the fields of the
/// file's `bytes`, each line taken; the rules that span keys are
/// [`finish`]'s.
///
/// # Errors
/// As [`decode`]'s, but [`finish`]'s.
pub fn decode_fields<'a>(name: &'a [u8], bytes: &'a [u8]) -> Result<(&'a str, Fields<'a>), Error>
{
    let name = profile_name(name)?;
    let text = crate::text(bytes)?;
    let mut fields = Fields::default();
    for entry in svc_grammar::entries(text)
    {
        let entry = entry.map_err(|MissingEquals(line)| Error {
            line,
            kind: ErrorKind::NoSeparator,
        })?;
        step(&mut fields, name, entry)?;
    }
    Ok((name, fields))
}

/// `name` as text when it is of the name form.
pub(crate) fn profile_name(name: &[u8]) -> Result<&str, Error>
{
    let refused = Error {
        line: 0,
        kind: ErrorKind::Name,
    };
    if !value::is_name(name)
    {
        return Err(refused);
    }
    core::str::from_utf8(name).map_err(|_| refused)
}

/// The leader `value` names, read from its words by [`leader_of`].
#[must_use]
pub fn leader(value: &str) -> Option<Leader<'_>>
{
    let mut words = tokens(value);
    leader_of([words.next(), words.next(), words.next(), words.next()])
}

/// The leader the first four words of a value, `words`, name: `app <identifier>
/// <entry>`, with no word after.
#[must_use]
pub fn leader_of(words: [Option<&str>; 4]) -> Option<Leader<'_>>
{
    match words
    {
        [Some("app"), Some(identifier), Some(entry), None] =>
        {
            (objsig::app::ident::is_identifier(identifier.as_bytes())
                && objsig::app::ident::is_entry_name(entry.as_bytes()))
            .then_some(Leader { identifier, entry })
        }
        _ => None,
    }
}

/// Take one line of the profile `name` into `fields`.
///
/// # Errors
/// [`ErrorKind::OwnerField`] for `owner`, [`ErrorKind::UnknownKey`],
/// [`ErrorKind::Repeated`], [`ErrorKind::Value`] for a value outside its
/// key's form, [`ErrorKind::Order`] for a `requires`, `endpoints`, `uses`
/// or `clients` list out of order, [`ErrorKind::SelfRequires`] for a
/// `requires` naming `name`, [`ErrorKind::SelfUses`] for a `uses` entry
/// naming it and [`ErrorKind::SelfClients`] for a `clients` list naming it,
/// each at the line.
pub fn step<'a>(fields: &mut Fields<'a>, name: &str, entry: Entry<'a>) -> Result<(), Error>
{
    let refuse = at(entry.line);
    if entry.key == OWNER_KEY
    {
        return Err(refuse(ErrorKind::OwnerField));
    }
    let Some(index) = KEYS.iter().position(|&key| key == entry.key)
    else
    {
        return Err(refuse(ErrorKind::UnknownKey));
    };
    let Some(seen) = fields.lines.get_mut(index)
    else
    {
        return Err(refuse(ErrorKind::UnknownKey));
    };
    if *seen != 0
    {
        return Err(refuse(ErrorKind::Repeated));
    }
    *seen = entry.line;
    take(fields, index, name, entry.value).map_err(refuse)
}

/// The refusal of a list value: `bad` for a malformed list, `ErrorKind::Order`
/// for one out of order or repeated.
fn list_refusal(bad: ErrorKind) -> impl FnOnce(ListFault) -> ErrorKind
{
    move |fault| match fault
    {
        ListFault::Form => bad,
        ListFault::Order => ErrorKind::Order,
    }
}

/// The values of `preset`.
const PRESETS: [(&str, Preset); 2] = [
    ("interactive", Preset::Interactive),
    ("server", Preset::Server),
];

/// The values of `start`.
const STARTS: [(&str, Start); 2] = [("open", Start::Open), ("boot", Start::Boot)];

/// The values of `endpoint_restart`.
const ENDPOINT_RESTARTS: [(&str, EndpointRestart); 2] = [
    ("keep", EndpointRestart::Keep),
    ("revoke", EndpointRestart::Revoke),
];

/// The values of `persist`.
const PERSISTS: [(&str, Persist); 2] = [("owner", Persist::Owner), ("none", Persist::None)];

/// The values of `on_exit`.
const ON_EXITS: [(&str, OnExit); 2] = [("end", OnExit::End), ("shutdown", OnExit::Shutdown)];

/// The values of `administration`.
const ADMINISTRATIONS: [(&str, Administration); 2] = [
    ("none", Administration::None),
    ("machine", Administration::Machine),
];

/// The value of `options` named `value`; `bad` for any other.
fn choice<T: Copy>(value: &str, options: &[(&str, T)], bad: ErrorKind) -> Result<T, ErrorKind>
{
    options
        .iter()
        .find(|&&(name, _)| name == value)
        .map(|&(_, chosen)| chosen)
        .ok_or(bad)
}

/// Read `value` as the key at `index` of [`KEYS`] into `fields`: the one
/// reader of a key's value, for a file's line ([`step`]) and for a record's
/// list (`crate::record`).
///
/// # Errors
/// [`ErrorKind::Value`] for a value that is not one line of text
/// ([`value::is_line`]), which a CR inside it makes it, or is outside its
/// key's form; the others as [`step`]'s.
pub(crate) fn take<'a>(
    fields: &mut Fields<'a>,
    index: usize,
    name: &str,
    value: &'a str,
) -> Result<(), ErrorKind>
{
    let key = KEYS.get(index).copied().unwrap_or_default();
    let bad = ErrorKind::Value(key);
    let bytes = value.as_bytes();
    if !value::is_line(bytes)
    {
        return Err(bad);
    }
    match index
    {
        key::LEADER => fields.leader = Some(leader(value).ok_or(bad)?),
        key::PRESET => fields.preset = choice(value, &PRESETS, bad)?,
        key::START => fields.start = choice(value, &STARTS, bad)?,
        key::REQUIRES =>
        {
            value::names(value).map_err(list_refusal(bad))?;
            if tokens(value).any(|required| required == name)
            {
                return Err(ErrorKind::SelfRequires);
            }
            fields.requires = value;
        }
        key::MEMORY_MAX => fields.memory_max = memory(bytes, bad)?,
        key::SERVICES_SHARE => fields.services_share = memory(bytes, bad)?,
        key::RESTART_LIMIT =>
        {
            let limit = value::decimal(bytes)
                .and_then(|limit| u32::try_from(limit).ok())
                .filter(|limit| (1..=RESTART_LIMIT_MAX).contains(limit))
                .ok_or(bad)?;
            fields.restart_limit = Some(limit);
        }
        key::RESTART_BACKOFF =>
        {
            let backoff = value::time_ms(bytes).filter(|&ms| ms > 0).ok_or(bad)?;
            fields.restart_backoff_ms = Some(backoff);
        }
        key::HANGUP_GRACE => fields.hangup_grace_ms = value::time_ms(bytes).ok_or(bad)?,
        key::PRIVATE_IMAGE => fields.private_image = value::yes_no(bytes).ok_or(bad)?,
        key::DEBUG_OPT_OUT => fields.debug_opt_out = Some(value::yes_no(bytes).ok_or(bad)?),
        key::UNSEALED => fields.unsealed = Some(value::yes_no(bytes).ok_or(bad)?),
        key::SETS => fields.sets = sets(value).ok_or(bad)?,
        key::ENDPOINTS =>
        {
            crate::endpoints::check_endpoints(value, name)?;
            fields.endpoints = value;
        }
        key::USES =>
        {
            crate::endpoints::check_uses(value, name)?;
            fields.uses = value;
        }
        key::ENDPOINT_RESTART => fields.endpoint_restart = choice(value, &ENDPOINT_RESTARTS, bad)?,
        key::CLIENTS =>
        {
            value::names(value).map_err(list_refusal(bad))?;
            if tokens(value).any(|client| client == name)
            {
                return Err(ErrorKind::SelfClients);
            }
            fields.clients = value;
        }
        key::PERSIST => fields.persist = choice(value, &PERSISTS, bad)?,
        key::SEEDS =>
        {
            fields.seeds = seeds(value).map_err(list_refusal(bad))?;
        }
        key::ON_EXIT => fields.on_exit = choice(value, &ON_EXITS, bad)?,
        key::TRUST => fields.trust = Some(trust(value).map_err(list_refusal(bad))?),
        key::LOG_SCOPE =>
        {
            log_scope(value).map_err(list_refusal(bad))?;
            fields.log_scope = value;
        }
        key::ADMINISTRATION => fields.administration = choice(value, &ADMINISTRATIONS, bad)?,
        _ => return Err(ErrorKind::UnknownKey),
    }
    Ok(())
}

/// Whether `path` is the install path of a set the view service reads: an
/// absolute install path (`objsig::name_is_install_path`) ending `.set`, of
/// at most `viewd_labels::SET_PATH_MAX` bytes.
#[must_use]
pub fn is_set_path(path: &str) -> bool
{
    path.len() <= ipc::viewd_labels::SET_PATH_MAX
        && path.as_bytes().ends_with(b".set")
        && objsig::name_is_install_path(path.as_bytes())
}

/// `value` when it is a `sets` list: 1 to `viewd_labels::SETS_MAX` set
/// paths ([`is_set_path`]), none named twice; `None` otherwise.
fn sets(value: &str) -> Option<&str>
{
    let mut count = 0usize;
    for path in tokens(value)
    {
        let repeated = tokens(value).take(count).any(|earlier| earlier == path);
        if repeated || !is_set_path(path)
        {
            return None;
        }
        count = count.saturating_add(1);
    }
    (1..=ipc::viewd_labels::SETS_MAX)
        .contains(&count)
        .then_some(value)
}

/// The `seeds` list `value` as a mask, bit `i` for
/// `sessiond_labels::TEST_SEEDS[i]`: one or more of those names but
/// `pwrmgr.shutdown` (`TEST_SEED_SHUTDOWN`), which only sessiond itself
/// holds (docs/session-supervision.md § Profiles), strictly ascending.
///
/// # Errors
/// [`ListFault::Form`] for an empty list, `pwrmgr.shutdown`, or a name
/// that is none of them, [`ListFault::Order`] for a name not after the one
/// before it.
pub(crate) fn seeds(value: &str) -> Result<u8, ListFault>
{
    let mut mask = 0u8;
    let mut last: Option<&str> = None;
    for name in tokens(value)
    {
        let index = ipc::sessiond_labels::TEST_SEEDS
            .iter()
            .position(|&seed| seed == name)
            .filter(|&index| index != ipc::sessiond_labels::TEST_SEED_SHUTDOWN)
            .ok_or(ListFault::Form)?;
        if last.is_some_and(|last| last >= name)
        {
            return Err(ListFault::Order);
        }
        last = Some(name);
        mask |= 1u8
            .checked_shl(u32::try_from(index).unwrap_or(u32::MAX))
            .unwrap_or(0);
    }
    if mask == 0
    {
        return Err(ListFault::Form);
    }
    Ok(mask)
}

/// The `trust` list `value`: one or more of [`SCOPES`], each after the one
/// before it in [`SCOPES`]' order, `system` among them.
///
/// # Errors
/// The first fault in the list's order: [`ListFault::Form`] for a word
/// that names no scope, [`ListFault::Order`] for a scope not after the one
/// before it, a repeat among them; then [`ListFault::Form`] for a list
/// that does not name `system`, an empty one among them.
pub(crate) fn trust(value: &str) -> Result<Trust, ListFault>
{
    let mut named = [false; SCOPES.len()];
    let mut last: Option<usize> = None;
    for word in tokens(value)
    {
        let index = SCOPES
            .iter()
            .position(|&scope| scope == word)
            .ok_or(ListFault::Form)?;
        if last.is_some_and(|last| last >= index)
        {
            return Err(ListFault::Order);
        }
        last = Some(index);
        if let Some(seen) = named.get_mut(index)
        {
            *seen = true;
        }
    }
    match named
    {
        [true, machine, owner] => Ok(Trust { machine, owner }),
        [false, ..] => Err(ListFault::Form),
    }
}

/// The `log_scope` value `value`: `own`, `own+system` or `all` alone, or
/// `sessions` and then 1 to [`LOG_SCOPE_PROFILES_MAX`] profile names,
/// strictly ascending ([`value::names`]).
///
/// # Errors
/// [`ListFault::Form`] for an empty value, a first word that names no scope, a word after
/// `own`, `own+system` or `all`, a `sessions` naming no profile or more
/// than [`LOG_SCOPE_PROFILES_MAX`], or a name not of the name form;
/// [`ListFault::Order`] for a name not above the one before it.
pub(crate) fn log_scope(value: &str) -> Result<LogScope<'_>, ListFault>
{
    let mut words = tokens(value);
    let scope = match words.next()
    {
        Some("own") => LogScope::Own,
        Some("own+system") => LogScope::OwnSystem,
        Some("all") => LogScope::All,
        Some("sessions") =>
        {
            let list = value
                .trim_start_matches(|c: char| u8::try_from(c).is_ok_and(value::is_separator))
                .strip_prefix("sessions")
                .ok_or(ListFault::Form)?;
            value::names(list)?;
            if tokens(list).count() > LOG_SCOPE_PROFILES_MAX
            {
                return Err(ListFault::Form);
            }
            return Ok(LogScope::Sessions(list));
        }
        None | Some(_) => return Err(ListFault::Form),
    };
    if words.next().is_some()
    {
        return Err(ListFault::Form);
    }
    Ok(scope)
}

/// A memory value: `none` (`None`) or a size in bytes; `bad` for any other.
fn memory(value: &[u8], bad: ErrorKind) -> Result<Option<u64>, ErrorKind>
{
    if value == b"none"
    {
        return Ok(None);
    }
    value::size(value).map(Some).ok_or(bad)
}

/// The profile `name` the lines that set `fields` state, once the rules that
/// span keys hold.
///
/// # Errors
/// In this order: [`ErrorKind::MissingLeader`] at line 0;
/// [`ErrorKind::RestartUnbounded`] at the line of the one restart field set;
/// [`ErrorKind::ServerNotAtBoot`] at the later of the `preset` and
/// `start` lines; [`ErrorKind::RestartNotServer`] at the earlier restart
/// field's line; [`ErrorKind::EndpointsNotServer`] at the later of the
/// `preset` and `endpoints` lines; [`ErrorKind::ShapeWithoutEndpoints`] at the
/// later of the `endpoints` and `endpoint_restart` lines;
/// [`ErrorKind::ClientsWithoutEndpoints`] at the later of the `endpoints` and
/// `clients` lines; [`ErrorKind::LeaderGrantsPastMax`] at the
/// later of the `endpoints` and `uses` lines;
/// [`ErrorKind::ShareNotBelowMax`] at the later of the two memory lines.
pub fn finish<'a>(name: &'a str, fields: &Fields<'a>) -> Result<Profile<'a>, Error>
{
    let line = |index: usize| fields.lines.get(index).copied().unwrap_or(0);
    let Some(leader) = fields.leader
    else
    {
        return Err(at(0)(ErrorKind::MissingLeader));
    };
    let restart = restart(fields).map_err(|(index, kind)| at(line(index))(kind))?;
    if fields.preset == Preset::Server && fields.start != Start::Boot
    {
        let later = line(key::PRESET).max(line(key::START));
        return Err(at(later)(ErrorKind::ServerNotAtBoot));
    }
    if restart.is_some() && fields.preset != Preset::Server
    {
        let earlier = line(key::RESTART_LIMIT).min(line(key::RESTART_BACKOFF));
        return Err(at(earlier)(ErrorKind::RestartNotServer));
    }
    if !fields.endpoints.is_empty() && fields.preset != Preset::Server
    {
        let later = line(key::PRESET).max(line(key::ENDPOINTS));
        return Err(at(later)(ErrorKind::EndpointsNotServer));
    }
    if fields.endpoints.is_empty() && line(key::ENDPOINT_RESTART) != 0
    {
        let later = line(key::ENDPOINTS).max(line(key::ENDPOINT_RESTART));
        return Err(at(later)(ErrorKind::ShapeWithoutEndpoints));
    }
    if fields.endpoints.is_empty() && !fields.clients.is_empty()
    {
        let later = line(key::ENDPOINTS).max(line(key::CLIENTS));
        return Err(at(later)(ErrorKind::ClientsWithoutEndpoints));
    }
    let grants = crate::endpoints::declared_entries(fields.endpoints)
        .count()
        .saturating_add(crate::endpoints::used_entries(fields.uses).count());
    if grants > crate::endpoints::LEADER_GRANTS_MAX
    {
        let later = line(key::ENDPOINTS).max(line(key::USES));
        return Err(at(later)(ErrorKind::LeaderGrantsPastMax));
    }
    if let (Some(max), Some(share)) = (fields.memory_max, fields.services_share)
        && share >= max
    {
        let later = line(key::MEMORY_MAX).max(line(key::SERVICES_SHARE));
        return Err(at(later)(ErrorKind::ShareNotBelowMax));
    }
    Ok(Profile {
        name,
        leader,
        preset: fields.preset,
        start: fields.start,
        requires: fields.requires,
        memory_max: fields.memory_max,
        services_share: fields.services_share,
        restart,
        hangup_grace_ms: fields.hangup_grace_ms,
        private_image: fields.private_image,
        debug_opt_out: fields.debug_opt_out.unwrap_or(true),
        unsealed: fields.unsealed.unwrap_or(false),
        sets: fields.sets,
        endpoints: fields.endpoints,
        uses: fields.uses,
        endpoint_restart: fields.endpoint_restart,
        clients: fields.clients,
        persist: fields.persist,
        seeds: fields.seeds,
        on_exit: fields.on_exit,
        trust: fields.trust.unwrap_or(Trust::of_preset(fields.preset)),
        log_scope: fields.log_scope,
        administration: fields.administration,
    })
}

/// The restart `fields` set: `Some` when they state both
/// `restart_limit` and `restart_backoff`, `None` when they state neither.
///
/// # Errors
/// The index of the one restart key set, with [`ErrorKind::RestartUnbounded`]:
/// a limit with no backoff, or a backoff with no limit.
fn restart(fields: &Fields<'_>) -> Result<Option<Restart>, (usize, ErrorKind)>
{
    match (fields.restart_limit, fields.restart_backoff_ms)
    {
        (Some(limit), Some(backoff_ms)) => Ok(Some(Restart { limit, backoff_ms })),
        (None, None) => Ok(None),
        (Some(_), None) => Err((key::RESTART_LIMIT, ErrorKind::RestartUnbounded)),
        (None, Some(_)) => Err((key::RESTART_BACKOFF, ErrorKind::RestartUnbounded)),
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const CONSOLE: &str = "leader = app test.seraph.a main\n";

    fn decode_str<'a>(name: &'a str, text: &'a str) -> Result<Profile<'a>, Error>
    {
        decode(name.as_bytes(), text.as_bytes())
    }

    fn refusal(text: &str) -> (usize, ErrorKind)
    {
        refusal_of("p", text)
    }

    fn refusal_of(name: &str, text: &str) -> (usize, ErrorKind)
    {
        let error = decode_str(name, text).unwrap_err();
        (error.line, error.kind)
    }

    // Defect caught: an unset key read as anything but its default, or a
    // comment or blank line taken for a field.
    #[test]
    fn a_profile_that_sets_only_its_leader_takes_every_default()
    {
        let text = format!("# the console\n\n{CONSOLE}");
        let profile = decode_str("console", &text).unwrap();
        assert_eq!(
            profile,
            Profile {
                name: "console",
                leader: Leader {
                    identifier: "test.seraph.a",
                    entry: "main"
                },
                preset: Preset::Interactive,
                start: Start::Open,
                requires: "",
                memory_max: None,
                services_share: None,
                restart: None,
                hangup_grace_ms: 0,
                private_image: false,
                debug_opt_out: true,
                unsealed: false,
                sets: "",
                endpoints: "",
                uses: "",
                endpoint_restart: EndpointRestart::Keep,
                clients: "",
                persist: Persist::Owner,
                seeds: 0,
                on_exit: OnExit::End,
                trust: Trust::INTERACTIVE,
                log_scope: "",
                administration: Administration::None,
            }
        );
        assert_eq!(profile.requires().count(), 0);
        assert_eq!(
            (
                profile.endpoints().count(),
                profile.uses().count(),
                profile.clients().count()
            ),
            (0, 0, 0)
        );
        assert_eq!(profile.sets().collect::<Vec<_>>(), [IMAGE_SET]);
    }

    // Defect caught: `administration` read as machine when absent, a value
    // read as the other, a value outside none and machine taken, or a second
    // line taken, so a session's view holds the crash-read capability its
    // profile did not ask for, or lacks one it did.
    #[test]
    fn administration_defaults_to_none_and_reads_none_and_machine()
    {
        let default = decode_str("console", CONSOLE).unwrap();
        assert_eq!(default.administration, Administration::None);
        for (value, want) in [
            ("none", Administration::None),
            ("machine", Administration::Machine),
        ]
        {
            let text = format!("{CONSOLE}administration = {value}\n");
            assert_eq!(
                decode_str("console", &text).unwrap().administration,
                want,
                "{value}"
            );
        }
        for value in ["", "Machine", "admin", "yes", "machine none", "owner"]
        {
            let text = format!("{CONSOLE}administration = {value}\n");
            assert_eq!(
                refusal_of("console", &text),
                (2, ErrorKind::Value("administration")),
                "{value:?}"
            );
        }
        assert_eq!(
            refusal_of(
                "console",
                &format!("{CONSOLE}administration = none\nadministration = machine\n")
            ),
            (3, ErrorKind::Repeated)
        );
    }

    // Defect caught: a server given the owner scope by default, a list that
    // omits system taken, a scope named out of order or twice taken, or a
    // word that names no scope read as one.
    #[test]
    fn trust_names_the_scopes_a_session_accepts_system_always()
    {
        let server = "leader = app test.seraph.a main\npreset = server\nstart = boot\n";
        assert_eq!(decode_str("s", server).unwrap().trust, Trust::SERVER);
        for (list, machine, owner) in [
            ("system", false, false),
            ("system machine", true, false),
            ("system\towner", false, true),
            ("system machine owner", true, true),
        ]
        {
            let text = format!("{server}trust = {list}\n");
            assert_eq!(
                decode_str("s", &text).unwrap().trust,
                Trust { machine, owner },
                "{list}"
            );
        }
        for (list, kind) in [
            ("machine", ErrorKind::Value("trust")),
            ("machine owner", ErrorKind::Value("trust")),
            ("system user", ErrorKind::Value("trust")),
            ("System", ErrorKind::Value("trust")),
            ("machine system", ErrorKind::Order),
            ("system system", ErrorKind::Order),
            ("system owner machine", ErrorKind::Order),
            ("machine machine bogus", ErrorKind::Order),
        ]
        {
            let text = format!("{CONSOLE}trust = {list}\n");
            assert_eq!(refusal(&text), (2, kind), "{list}");
        }
    }

    // Defect caught: endpoints or uses read from another line, an
    // interactive profile taken as a server of endpoints, or a refusal of
    // either list placed at another line.
    #[test]
    fn endpoints_are_a_servers_and_uses_any_profiles()
    {
        let text = "leader = app test.seraph.a main\npreset = server\nstart = boot\n\
                    endpoints = echo:0+1 log\nuses = db:sql:2\n";
        let profile = decode_str("srv", text).unwrap();
        let declared: Vec<_> = profile
            .endpoints()
            .map(|d| (d.endpoint, d.rights))
            .collect();
        assert_eq!(declared, [("echo", 3), ("log", 0)]);
        let used: Vec<_> = profile.uses().map(|u| (u.name, u.rights)).collect();
        assert_eq!(used, [("db:sql", 4)]);
        let client = decode_str("c", "leader = app test.seraph.a main\nuses = srv:echo\n").unwrap();
        assert_eq!(
            client.uses().map(|u| u.profile).collect::<Vec<_>>(),
            ["srv"]
        );
        assert_eq!(
            refusal("leader = app test.seraph.a main\nendpoints = echo\n"),
            (2, ErrorKind::EndpointsNotServer)
        );
        assert_eq!(
            refusal("endpoints = echo\nleader = app test.seraph.a main\npreset = interactive\n"),
            (3, ErrorKind::EndpointsNotServer)
        );
        assert_eq!(
            refusal("leader = app test.seraph.a main\nuses = p:echo\n"),
            (2, ErrorKind::SelfUses)
        );
        assert_eq!(
            refusal("leader = app test.seraph.a main\nuses = b:x a:x\n"),
            (2, ErrorKind::Order)
        );
        assert_eq!(
            refusal("leader = app test.seraph.a main\nuses = a:x\nuses = b:x\n"),
            (3, ErrorKind::Repeated)
        );
    }

    /// A server profile of the name `srv` with the endpoint `echo`, then `rest`.
    fn serving(rest: &str) -> String
    {
        format!("{CONSOLE}preset = server\nstart = boot\nendpoints = echo\n{rest}")
    }

    // Defect caught: `endpoint_restart` read as revoke when absent, a value
    // read as the other, or a value outside keep and revoke taken, so a
    // restart revokes endpoint originals its profile did not ask to, or keeps
    // ones it did.
    #[test]
    fn endpoint_restart_defaults_to_keep_and_reads_keep_and_revoke()
    {
        let bare = serving("");
        let default = decode_str("srv", &bare).unwrap();
        assert_eq!(default.endpoint_restart, EndpointRestart::Keep);
        for (value, want) in [
            ("keep", EndpointRestart::Keep),
            ("revoke", EndpointRestart::Revoke),
        ]
        {
            let text = serving(&format!("endpoint_restart = {value}\n"));
            assert_eq!(
                decode_str("srv", &text).unwrap().endpoint_restart,
                want,
                "{value}"
            );
        }
        for value in ["", "Keep", "restart", "yes", "keep revoke"]
        {
            let text = serving(&format!("endpoint_restart = {value}\n"));
            assert_eq!(
                refusal_of("srv", &text),
                (5, ErrorKind::Value("endpoint_restart")),
                "{value:?}"
            );
        }
        assert_eq!(
            refusal_of(
                "srv",
                &serving("endpoint_restart = keep\nendpoint_restart = keep\n")
            ),
            (6, ErrorKind::Repeated)
        );
    }

    // Defect caught: `endpoint_restart` taken on a profile that serves no
    // endpoint, or its refusal placed at another line than the later of its
    // own and the `endpoints` line.
    #[test]
    fn endpoint_restart_needs_endpoints()
    {
        let server = "leader = app test.seraph.a main\npreset = server\nstart = boot\n";
        assert_eq!(
            refusal(&format!("{server}endpoint_restart = revoke\n")),
            (4, ErrorKind::ShapeWithoutEndpoints)
        );
        assert_eq!(
            refusal("leader = app test.seraph.a main\nendpoint_restart = keep\n"),
            (2, ErrorKind::ShapeWithoutEndpoints)
        );
        // The endpoints line, when it follows, is the later one but is taken.
        let after = format!("{server}endpoint_restart = revoke\nendpoints = echo\n");
        assert_eq!(
            decode_str("srv", &after).unwrap().endpoint_restart,
            EndpointRestart::Revoke
        );
        // The refusal of endpoints on an interactive profile comes first.
        assert_eq!(
            refusal("leader = app test.seraph.a main\nendpoints = echo\nendpoint_restart = keep\n"),
            (2, ErrorKind::EndpointsNotServer)
        );
    }

    // Defect caught: `clients` read from another line, taken when out of
    // order, repeated, naming the profile itself or of no name form, or
    // dropped when written, so a server admits profiles its text did not
    // name.
    #[test]
    fn clients_are_ascending_names_that_never_name_the_profile()
    {
        let named = serving("clients = a b\n");
        let profile = decode_str("srv", &named).unwrap();
        assert_eq!(profile.clients().collect::<Vec<_>>(), ["a", "b"]);
        let bare = serving("");
        assert_eq!(decode_str("srv", &bare).unwrap().clients().count(), 0);
        for (value, kind) in [
            ("srv", ErrorKind::SelfClients),
            ("a srv", ErrorKind::SelfClients),
            ("b a", ErrorKind::Order),
            ("a a", ErrorKind::Order),
            ("a A", ErrorKind::Value("clients")),
            ("", ErrorKind::Value("clients")),
        ]
        {
            let text = serving(&format!("clients = {value}\n"));
            assert_eq!(refusal_of("srv", &text), (5, kind), "{value:?}");
        }
        assert_eq!(
            refusal_of("srv", &serving("clients = a\nclients = b\n")),
            (6, ErrorKind::Repeated)
        );
    }

    // Defect caught: `clients` taken on a profile that serves no endpoint,
    // or its refusal placed at another line than the later of its own and
    // the `endpoints` line, or judged before the shape's.
    #[test]
    fn clients_need_endpoints()
    {
        let server = "leader = app test.seraph.a main\npreset = server\nstart = boot\n";
        assert_eq!(
            refusal(&format!("{server}clients = a\n")),
            (4, ErrorKind::ClientsWithoutEndpoints)
        );
        assert_eq!(
            refusal(&format!("{server}clients = a\nendpoint_restart = keep\n")),
            (5, ErrorKind::ShapeWithoutEndpoints)
        );
        let after = format!("{server}clients = a\nendpoints = echo\n");
        assert_eq!(decode_str("srv", &after).unwrap().clients().count(), 1);
    }

    // Defect caught: an app leader's profile refused for the endpoints it
    // serves or uses, so an app cannot be a server or a client.
    #[test]
    fn an_app_leader_serves_and_uses_endpoints()
    {
        let text = "leader = app test.seraph.a main\npreset = server\nstart = boot\n\
                    endpoints = echo log\nuses = db:sql\n";
        let profile = decode_str("srv", text).unwrap();
        assert_eq!(
            (profile.endpoints().count(), profile.uses().count()),
            (2, 1)
        );
        let client = decode_str("c", "leader = app test.seraph.a main\nuses = srv:echo\n").unwrap();
        assert_eq!(client.uses().count(), 1);
    }

    /// The `endpoints` line serving `endpoints` endpoints and the `uses` line
    /// using `uses` endpoints, each at most 8 names in ascending order.
    fn grants_lines(endpoints: usize, uses: usize) -> (String, String)
    {
        let names = "abcdefgh";
        let endpoints_line = format!(
            "endpoints = {}\n",
            (0..endpoints)
                .map(|i| names[i..=i].to_string())
                .collect::<Vec<_>>()
                .join(" ")
        );
        let uses_line = format!(
            "uses = {}\n",
            (0..uses)
                .map(|i| format!("q:{}", &names[i..=i]))
                .collect::<Vec<_>>()
                .join(" ")
        );
        (endpoints_line, uses_line)
    }

    /// The profile of an app leader that serves and uses the given lines, the
    /// later of which is line 5.
    fn grants_text(first: &str, second: &str) -> String
    {
        format!("leader = app test.seraph.a main\npreset = server\nstart = boot\n{first}{second}")
    }

    // Defect caught: the granted-table bound counted against one list alone,
    // off by one, or the refusal placed at the earlier of the two lines.
    #[test]
    fn endpoints_and_uses_together_fit_the_leaders_granted_table()
    {
        assert_eq!(crate::endpoints::LEADER_GRANTS_MAX, 12);
        for (endpoints, uses) in [(8, 4), (4, 8), (6, 6), (8, 1), (1, 8)]
        {
            let (e, u) = grants_lines(endpoints, uses);
            for text in [grants_text(&e, &u), grants_text(&u, &e)]
            {
                assert!(decode_str("srv", &text).is_ok(), "{text}");
            }
        }
        for (endpoints, uses) in [(8, 5), (5, 8), (8, 8)]
        {
            let (e, u) = grants_lines(endpoints, uses);
            for text in [grants_text(&e, &u), grants_text(&u, &e)]
            {
                assert_eq!(
                    refusal_of("srv", &text),
                    (5, ErrorKind::LeaderGrantsPastMax),
                    "{text}"
                );
            }
        }
    }

    // Defect caught: `unsealed` read as set when absent, or dropped when
    // written, so a session's tree carries procmgr's unsealed mark against its
    // profile, or lacks it under a profile that asks for it.
    #[test]
    fn unsealed_defaults_to_no_and_reads_yes_and_no()
    {
        let base = "leader = app test.seraph.a main\n";
        assert!(!decode_str("p", base).unwrap().unsealed);
        let yes = format!("{base}unsealed = yes\n");
        assert!(decode_str("p", &yes).unwrap().unsealed);
        let no = format!("{base}unsealed = no\n");
        assert!(!decode_str("p", &no).unwrap().unsealed);
    }

    // Defect caught: a value of `unsealed` other than yes or no taken as one
    // of them, so the mark follows a misspelt profile.
    #[test]
    fn unsealed_refuses_a_value_that_is_not_yes_or_no()
    {
        for value in ["on", "true", "1", "", "YES"]
        {
            let text = format!("leader = app test.seraph.a main\nunsealed = {value}\n");
            assert_eq!(
                refusal(&text),
                (2, ErrorKind::Value("unsealed")),
                "{value:?}"
            );
        }
    }

    // Defect caught: a profile's `log_scope` resolved to a wider read scope
    // than it names: the system's entries under `own`, an owner of a profile
    // sessiond does not hold standing in for it, or a `sessions` scope that
    // shows the session's own owner or every entry.
    #[test]
    fn a_log_scope_resolves_to_the_read_scope_it_names()
    {
        let own = OwnerId([1; 16]);
        let owner_of = |name: &str| match name
        {
            "base" => Some(OwnerId([2; 16])),
            "console" => Some(OwnerId([3; 16])),
            _ => None,
        };
        assert_eq!(
            LogScope::Own.read_scope(own, owner_of),
            Scope::new(&[own]).unwrap()
        );
        assert_eq!(
            LogScope::OwnSystem.read_scope(own, owner_of),
            Scope::new(&[own]).unwrap().with_system()
        );
        assert_eq!(LogScope::All.read_scope(own, owner_of), Scope::ALL);
        let named = LogScope::of_value("sessions base console gone");
        let scope = named.read_scope(own, owner_of);
        assert_eq!(scope.owners(), [OwnerId([2; 16]), OwnerId([3; 16])]);
        assert!(!scope.system && !scope.all);
        assert_eq!(
            LogScope::of_value("sessions gone").read_scope(own, owner_of),
            Scope::NONE
        );
        assert_eq!(LogScope::of_value(""), LogScope::Own);
        assert_eq!(LogScope::of_value("everything"), LogScope::Own);
    }

    // Defect caught: an absent `log_scope` read as a wider scope than `own`, so
    // a session's reader sees entries of sessions that are not its owner's.
    #[test]
    fn log_scope_defaults_to_own()
    {
        let profile = decode_str("p", CONSOLE).unwrap();
        assert_eq!(profile.log_scope(), LogScope::Own);
        assert_eq!(profile.log_scope().profiles().count(), 0);
    }

    // Defect caught: a form of `log_scope` read as another scope, or the
    // profiles of `sessions` dropped, reordered or cut at the first, so a
    // reader is shown entries its profile does not grant.
    #[test]
    fn log_scope_reads_each_form()
    {
        for (value, scope) in [
            ("own", LogScope::Own),
            ("own+system", LogScope::OwnSystem),
            ("all", LogScope::All),
        ]
        {
            let text = format!("{CONSOLE}log_scope = {value}\n");
            let profile = decode_str("p", &text).unwrap();
            assert_eq!(profile.log_scope(), scope, "{value}");
            assert_eq!(profile.log_scope().profiles().count(), 0, "{value}");
        }
        let one = format!("{CONSOLE}log_scope = sessions base\n");
        let profile = decode_str("p", &one).unwrap();
        assert!(matches!(profile.log_scope(), LogScope::Sessions(_)));
        assert!(profile.log_scope().profiles().eq(["base"]));
        let eight = format!("{CONSOLE}log_scope = sessions a b c d e f g h\n");
        let profile = decode_str("p", &eight).unwrap();
        assert!(matches!(profile.log_scope(), LogScope::Sessions(_)));
        assert!(
            profile
                .log_scope()
                .profiles()
                .eq(["a", "b", "c", "d", "e", "f", "g", "h"])
        );
    }

    // Defect caught: a `log_scope` out of its forms taken, so a profile's
    // sessions read a scope its author did not write: an empty value, an
    // unknown word, a word after a scope that takes none, `sessions` with no
    // name, with more than LOG_SCOPE_PROFILES_MAX, or with a name out of the
    // name form.
    #[test]
    fn log_scope_refuses_a_value_out_of_its_forms()
    {
        for value in [
            "",
            "mine",
            "own extra",
            "all own",
            "sessions",
            "sessions a b c d e f g h i",
            "sessions Upper",
        ]
        {
            let text = format!("{CONSOLE}log_scope = {value}\n");
            assert_eq!(
                refusal(&text),
                (2, ErrorKind::Value("log_scope")),
                "{value:?}"
            );
        }
    }

    // Defect caught: the names of `sessions` taken out of order or twice, so
    // a scope's owners are listed in a form the resolution of its profiles
    // does not expect.
    #[test]
    fn log_scope_refuses_names_out_of_order_and_repeated()
    {
        for value in ["sessions b a", "sessions a a"]
        {
            let text = format!("{CONSOLE}log_scope = {value}\n");
            assert_eq!(refusal(&text), (2, ErrorKind::Order), "{value:?}");
        }
    }

    // Defect caught: a set list the view service's INIT cannot carry taken
    // at load, so every session of the profile fails at its open: a relative
    // path, one not ending `.set`, one past SET_PATH_MAX, a set named twice,
    // or more than SETS_MAX sets.
    #[test]
    fn a_sets_list_holds_what_init_carries()
    {
        let long = format!(
            "/system/{}.set",
            "a".repeat(ipc::viewd_labels::SET_PATH_MAX)
        );
        let five = "/a.set /b.set /c.set /d.set /e.set";
        for value in [
            "system/a.set",
            "/system/a.sets",
            "/system/a.set /system/a.set",
            long.as_str(),
            five,
        ]
        {
            let text = format!("leader = app test.seraph.a main\nsets = {value}\n");
            assert_eq!(refusal(&text), (2, ErrorKind::Value("sets")), "{value:?}");
        }
        let four = decode_str(
            "p",
            "leader = app test.seraph.a main\nsets = /a.set /b.set /c.set /d.set\n",
        )
        .unwrap();
        assert_eq!(four.sets().count(), ipc::viewd_labels::SETS_MAX);
    }

    // Defect caught: a field read from another key's line, a unit or a list
    // misread, so a session runs under another budget, order or grace.
    #[test]
    fn every_field_is_read_from_its_own_line()
    {
        let text = "leader = app org.seraph.leader main\n\
                    preset = server\n\
                    start = boot\n\
                    requires = base logs\n\
                    memory_max = 2G\n\
                    services_share = 64M\n\
                    restart_limit = 3\n\
                    restart_backoff = 500ms\n\
                    hangup_grace = 2s\n\
                    private_image = yes\n\
                    debug_opt_out = no\n\
                    sets = /system/tests/b.set /system/config/apps.set\n\
                    persist = none\n";
        let profile = decode_str("server", text).unwrap();
        assert!(!profile.debug_opt_out);
        assert_eq!(profile.persist, Persist::None);
        assert_eq!(
            profile.sets().collect::<Vec<_>>(),
            ["/system/tests/b.set", IMAGE_SET]
        );
        assert_eq!(
            profile.leader,
            Leader {
                identifier: "org.seraph.leader",
                entry: "main"
            }
        );
        assert_eq!(profile.preset, Preset::Server);
        assert_eq!(profile.start, Start::Boot);
        assert_eq!(profile.requires().collect::<Vec<_>>(), ["base", "logs"]);
        assert_eq!(profile.memory_max, Some(2 << 30));
        assert_eq!(profile.services_share, Some(64 << 20));
        assert_eq!(
            profile.restart,
            Some(Restart {
                limit: 3,
                backoff_ms: 500
            })
        );
        assert_eq!(profile.hangup_grace_ms, 2000);
        assert!(profile.private_image);
    }

    // Defect caught: a seed sessiond does not take given to a leader, the
    // power-off authority given to a leader, a seed listed twice or out of
    // order taken, seeds refused on a profile an app leads, whose view
    // service takes them, or a power-off read from another value.
    #[test]
    fn seeds_name_sessiond_test_seeds()
    {
        let profile = decode_str(
            "usertest",
            "leader = app test.seraph.a main
             seeds = logd.control logd.query pwrmgr.deny
             on_exit = shutdown
",
        )
        .unwrap();
        assert_eq!(profile.seeds, 0b1110);
        assert_eq!(profile.on_exit, OnExit::Shutdown);
        assert_eq!(
            decode_str(
                "p",
                "leader = app test.seraph.a main
on_exit = end
"
            )
            .unwrap()
            .on_exit,
            OnExit::End
        );
        for (value, kind) in [
            ("", ErrorKind::Value("seeds")),
            ("svcmgr.boot", ErrorKind::Value("seeds")),
            ("pwrmgr.shutdown", ErrorKind::Value("seeds")),
            (
                "logd.query pwrmgr.deny pwrmgr.shutdown",
                ErrorKind::Value("seeds"),
            ),
            ("logd.query logd.control", ErrorKind::Order),
            ("logd.query logd.query", ErrorKind::Order),
            ("pwrmgr.deny Pwrmgr.shutdown", ErrorKind::Value("seeds")),
        ]
        {
            assert_eq!(
                refusal(&format!(
                    "leader = app test.seraph.a main
seeds = {value}
"
                )),
                (2, kind),
                "{value:?}"
            );
        }
        assert_eq!(
            refusal(
                "leader = app test.seraph.a main
on_exit = power-off
"
            ),
            (2, ErrorKind::Value("on_exit"))
        );
        assert_eq!(
            decode_str(
                "p",
                "seeds = pwrmgr.deny
leader = app org.seraph.leader main
"
            )
            .unwrap()
            .seeds,
            0b0010
        );
    }

    // Defect caught: a profile that powers the system off, or hands its
    // leader a test seed, taken by a sessiond that holds no such seed, as in
    // every image but the usertest image.
    #[test]
    fn a_profile_needing_a_test_seed_sessiond_lacks_is_refused()
    {
        let shutdown = decode_str(
            "t",
            "leader = app test.seraph.a main
on_exit = shutdown
",
        )
        .unwrap();
        assert!(shutdown.lacks_test_seeds(0));
        assert!(shutdown.lacks_test_seeds(0b1110));
        assert!(!shutdown.lacks_test_seeds(0b0001));
        let seeded = decode_str(
            "t",
            "leader = app test.seraph.a main
seeds = logd.query pwrmgr.deny
",
        )
        .unwrap();
        assert!(seeded.lacks_test_seeds(0));
        assert!(seeded.lacks_test_seeds(0b0010));
        assert!(!seeded.lacks_test_seeds(0b0110));
        let plain = decode_str("t", CONSOLE).unwrap();
        assert!(!plain.lacks_test_seeds(0));
    }

    // Defect caught: a leader of no form but an app's, a program path taken as
    // a leader, an identifier of one component or a trailing word taken, so
    // sessiond creates what the signer did not name.
    #[test]
    fn a_leader_is_an_app_entry()
    {
        assert_eq!(
            leader("app   org.seraph.shell   main"),
            Some(Leader {
                identifier: "org.seraph.shell",
                entry: "main"
            })
        );
        for bad in [
            "",
            "program",
            "program /a",
            "program /a/b",
            "program   /a /b",
            "app shell main",
            "app org.seraph.shell",
            "app org.seraph.shell Main",
            "app org.seraph.shell main extra",
            "service /a",
        ]
        {
            assert_eq!(leader(bad), None, "{bad:?}");
        }
    }

    // Defect caught: a profile applied in part when a line is at fault, or
    // the fault reported at another line, so the log names the wrong line.
    #[test]
    fn a_line_at_fault_refuses_the_profile_with_its_line()
    {
        let cases: [(&str, usize, ErrorKind); 16] = [
            (
                "leader = app test.seraph.a main\nmode = x\n",
                2,
                ErrorKind::UnknownKey,
            ),
            (
                "leader = app test.seraph.a main\nLeader = program /b\n",
                2,
                ErrorKind::UnknownKey,
            ),
            (
                "leader = app test.seraph.a main\nleader = app test.seraph.a main\n",
                2,
                ErrorKind::Repeated,
            ),
            (
                "leader = app test.seraph.a main\nno separator\n",
                2,
                ErrorKind::NoSeparator,
            ),
            ("leader = program a\n", 1, ErrorKind::Value("leader")),
            (
                "# c\nleader = app test.seraph.a main\npreset = desktop\n",
                3,
                ErrorKind::Value("preset"),
            ),
            (
                "leader = app test.seraph.a main\nstart = later\n",
                2,
                ErrorKind::Value("start"),
            ),
            (
                "leader = app test.seraph.a main\npersist = disk\n",
                2,
                ErrorKind::Value("persist"),
            ),
            (
                "leader = app test.seraph.a main\nmemory_max = 0M\n",
                2,
                ErrorKind::Value("memory_max"),
            ),
            (
                "leader = app test.seraph.a main\nservices_share = 1K\n",
                2,
                ErrorKind::Value("services_share"),
            ),
            (
                "leader = app test.seraph.a main\nhangup_grace = 2\n",
                2,
                ErrorKind::Value("hangup_grace"),
            ),
            (
                "leader = app test.seraph.a main\ndebug_opt_out = off\n",
                2,
                ErrorKind::Value("debug_opt_out"),
            ),
            (
                "leader = app test.seraph.a main\nunsealed = on\n",
                2,
                ErrorKind::Value("unsealed"),
            ),
            (
                "leader = app test.seraph.a main\nlog_scope = mine\n",
                2,
                ErrorKind::Value("log_scope"),
            ),
            (
                "leader = app test.seraph.a main\nprivate_image = on\n",
                2,
                ErrorKind::Value("private_image"),
            ),
            (
                "leader = app test.seraph.a main\nrequires = \n",
                2,
                ErrorKind::Value("requires"),
            ),
        ];
        for (text, line, kind) in cases
        {
            assert_eq!(refusal(text), (line, kind), "{text:?}");
        }
        assert_eq!(
            refusal("leader = app test.seraph.a main\nview_system = on\n"),
            (2, ErrorKind::UnknownKey)
        );
        assert_eq!(
            refusal("leader = program /a\n"),
            (1, ErrorKind::Value("leader"))
        );
        assert_eq!(
            Error {
                line: 2,
                kind: ErrorKind::Value("preset")
            }
            .to_string(),
            "line 2: a value preset does not take"
        );
    }

    // Defect caught: an owner taken from a profile, so a signer of a profile
    // chooses whose storage its sessions write.
    #[test]
    fn owner_is_never_a_profile_field()
    {
        assert_eq!(
            refusal("leader = app test.seraph.a main\nowner = 0123\n"),
            (2, ErrorKind::OwnerField)
        );
    }

    // Defect caught: a profile that requires itself, a repeat, or names out
    // of order taken, so the start order waits forever or names one session
    // twice.
    #[test]
    fn requires_is_ascending_and_never_names_the_profile()
    {
        assert_eq!(
            refusal("leader = app test.seraph.a main\nrequires = b p\n"),
            (2, ErrorKind::SelfRequires)
        );
        assert_eq!(
            refusal("leader = app test.seraph.a main\nrequires = c b\n"),
            (2, ErrorKind::Order)
        );
        assert_eq!(
            refusal("leader = app test.seraph.a main\nrequires = b b\n"),
            (2, ErrorKind::Order)
        );
        assert_eq!(
            refusal("leader = app test.seraph.a main\nrequires = b B\n"),
            (2, ErrorKind::Value("requires"))
        );
    }

    // Defect caught: a profile with no leader taken, or one whose name is
    // not of the name form, which the owner registry and the log key on.
    #[test]
    fn a_profile_needs_a_leader_and_a_name_of_the_name_form()
    {
        assert_eq!(
            refusal("preset = interactive\n"),
            (0, ErrorKind::MissingLeader)
        );
        assert_eq!(refusal(""), (0, ErrorKind::MissingLeader));
        let longest = "a".repeat(objsig::app::ident::ENTRY_NAME_MAX);
        decode_str(&longest, CONSOLE).unwrap();
        let too_long = "a".repeat(objsig::app::ident::ENTRY_NAME_MAX + 1);
        for bad in ["", "Console", "-a", "a b", "a/b", too_long.as_str()]
        {
            assert_eq!(
                decode_str(bad, CONSOLE).unwrap_err(),
                Error {
                    line: 0,
                    kind: ErrorKind::Name
                },
                "{bad:?}"
            );
        }
    }

    // Defect caught: a restart limit with no backoff, which would restart a
    // failing server at once, or a backoff with no limit, which would
    // restart it for ever; or an out-of-range limit.
    #[test]
    fn a_profile_restarts_only_with_both_its_limit_and_its_backoff()
    {
        let server = "leader = app test.seraph.a main\npreset = server\nstart = boot\n";
        let with = |rest: &str| format!("{server}{rest}");
        assert_eq!(
            refusal(&with("restart_limit = 1\n")),
            (4, ErrorKind::RestartUnbounded)
        );
        assert_eq!(
            refusal(&with("private_image = no\nrestart_backoff = 1s\n")),
            (5, ErrorKind::RestartUnbounded)
        );
        assert_eq!(decode_str("s", server).unwrap().restart, None);
        let max = RESTART_LIMIT_MAX;
        let both = with(&format!("restart_backoff = 1ms\nrestart_limit = {max}\n"));
        let taken = decode_str("s", &both).unwrap();
        assert_eq!(
            taken.restart,
            Some(Restart {
                limit: max,
                backoff_ms: 1
            })
        );
        for bad in [
            "restart_limit = 0",
            &format!("restart_limit = {}", max + 1),
            "restart_backoff = 0s",
        ]
        {
            assert!(
                matches!(
                    refusal(&with(&format!("{bad}\n"))),
                    (4, ErrorKind::Value(_))
                ),
                "{bad:?}"
            );
        }
    }

    // Defect caught: a server that waits for an interface no image binds it
    // to, or an interactive profile sessiond restarts with no interface to
    // hand it streams.
    #[test]
    fn a_server_starts_at_boot_and_only_a_server_restarts()
    {
        assert_eq!(
            refusal("leader = app test.seraph.a main\npreset = server\n"),
            (2, ErrorKind::ServerNotAtBoot)
        );
        assert_eq!(
            refusal("leader = app test.seraph.a main\nstart = open\npreset = server\n"),
            (3, ErrorKind::ServerNotAtBoot)
        );
        assert_eq!(
            refusal(
                "leader = app test.seraph.a main\nstart = boot\nrestart_backoff = 1s\nrestart_limit = 1\n"
            ),
            (3, ErrorKind::RestartNotServer)
        );
        // An interactive profile sessiond starts at boot, as the test profile.
        decode_str("test", "leader = app test.seraph.a main\nstart = boot\n").unwrap();
    }

    // Defect caught: a services share at or above a finite session max,
    // which leaves the jobs node no pages.
    #[test]
    fn services_share_lies_below_a_finite_memory_max()
    {
        assert_eq!(
            refusal("leader = app test.seraph.a main\nmemory_max = 64M\nservices_share = 64M\n"),
            (3, ErrorKind::ShareNotBelowMax)
        );
        assert_eq!(
            refusal("leader = app test.seraph.a main\nservices_share = 1G\nmemory_max = 512M\n"),
            (3, ErrorKind::ShareNotBelowMax)
        );
        let split = decode_str(
            "p",
            "leader = app test.seraph.a main\nmemory_max = 64M\nservices_share = 63M\n",
        )
        .unwrap();
        assert_eq!(
            (split.memory_max, split.services_share),
            (Some(64 << 20), Some(63 << 20))
        );
        let open = decode_str(
            "p",
            "leader = app test.seraph.a main\nmemory_max = none\nservices_share = 1G\n",
        )
        .unwrap();
        assert_eq!(
            (open.memory_max, open.services_share),
            (None, Some(1 << 30))
        );
    }

    // Defect caught: a byte outside the alphabet, or a file past one
    // verified read, decoded.
    #[test]
    fn a_file_is_printable_ascii_within_one_verified_read()
    {
        assert_eq!(
            refusal("leader = app test.seraph.a main\n# caf\u{e9}\n"),
            (2, ErrorKind::NotAscii)
        );
        assert_eq!(
            refusal("leader = app test.seraph.a main\0\n"),
            (1, ErrorKind::NotAscii)
        );
        let comment = "#".repeat(usize::try_from(crate::FILE_MAX).unwrap() - CONSOLE.len());
        decode_str("p", &format!("{CONSOLE}{comment}")).unwrap();
        assert_eq!(
            refusal(&format!("{CONSOLE}{comment}#")),
            (0, ErrorKind::TooLong)
        );
        decode_str(
            "p",
            "leader = app test.seraph.a main\r\n\tprivate_image = yes\r\n",
        )
        .unwrap();
    }
}

#[cfg(kani)]
mod proofs
{
    //! The decoder of a profile proved in the induction form
    //! (docs/testing.md § Bounded verification, Parser proofs): the leader of
    //! four words in each case of its reading; one line's step from any state,
    //! on every key with each outcome of its value; and the end check on any
    //! state. [`decode`]'s loop over the lines (`svc_grammar::entries`,
    //! proved in its crate), its name and alphabet reads, and [`leader`]'s
    //! walk of a value's words (`crate::value::Tokens`) are the drivers the
    //! replay test and the fuzz target check through `property::profile_holds`
    //! and `property::leader_holds`. The value readers are proved in
    //! `crate::value`.

    use svc_grammar::Entry;

    use super::{
        Administration, EndpointRestart, Fields, Leader, OWNER_KEY, OnExit, Persist, Preset, Start,
        Trust,
    };
    use crate::property;

    /// The leader of four words, each case of [`property::leader_of_holds`]'s
    /// reading: no word; each form taken; each form with a word missing and
    /// with a word too many; a path out of the install form, an identifier
    /// and an entry out of theirs; a first word of neither form; a word after
    /// a gap. The forms' predicates (`objsig::name_is_install_path`,
    /// `objsig::app::ident::is_identifier`, `is_entry_name`) are the
    /// `objsig` crate's and are reached here on both outcomes; this proves
    /// the structure of the words around them. The bound covers the longest
    /// word, `app`. Each case is its own call on constant words, so the
    /// solver reads each word's length and bytes as constants.
    #[kani::proof]
    #[kani::unwind(9)]
    fn leader_of_holds_on_every_word_form()
    {
        property::leader_of_holds([None, None, None, None]);
        property::leader_of_holds([Some("program"), Some("/a"), None, None]);
        property::leader_of_holds([Some("app"), Some("a.b"), Some("a"), None]);
        property::leader_of_holds([Some("app"), Some("a"), Some("a"), None]);
        property::leader_of_holds([Some("app"), Some("a.b"), Some("A"), None]);
        property::leader_of_holds([Some("app"), Some("a.b"), None, None]);
        property::leader_of_holds([Some("app"), Some("a.b"), Some("a"), Some("a")]);
        property::leader_of_holds([Some("x"), Some("/a"), None, None]);
        property::leader_of_holds([None, Some("/a"), None, None]);
    }

    /// One line of a profile named `p` with `key` and `value`, from any lines
    /// already set. The harnesses below take each key of the format with each
    /// outcome of its value (taken, each refusal), `owner` and a key of none,
    /// split by key so each fits its bound. The value readers are proved on
    /// every short value in `crate::value`, and the leader's structure in
    /// [`leader_of_holds_on_every_word_form`]; these prove the step around
    /// them: its key lookup, its repeat check and its setting of one field.
    /// Each line is its own call on constant text, so the solver reads its
    /// lengths and bytes as constants; the bound of 24 covers the longest
    /// key, `restart_backoff`, 15 bytes, and the walk of [`KEYS`]'s 23 keys.
    fn step_from_any_state(key: &str, value: &str)
    {
        let fields = Fields {
            lines: kani::any(),
            ..Fields::default()
        };
        let entry = Entry {
            line: kani::any(),
            key,
            value,
        };
        property::profile_step_holds(&fields, "p", entry);
    }

    /// [`step_from_any_state`] on a leader taken.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_a_leader()
    {
        step_from_any_state("leader", "app a.b a");
    }

    /// [`step_from_any_state`] on a leader refused.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_a_refused_leader()
    {
        step_from_any_state("leader", "a");
    }

    /// [`step_from_any_state`] on `owner` and a key of none.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_owner_and_unknown_keys()
    {
        step_from_any_state(OWNER_KEY, "a");
        step_from_any_state("mode", "a");
    }

    /// [`step_from_any_state`] on the preset and the start.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_preset_and_start()
    {
        step_from_any_state("preset", "interactive");
        step_from_any_state("preset", "server");
        step_from_any_state("preset", "x");
        step_from_any_state("start", "open");
        step_from_any_state("start", "boot");
        step_from_any_state("start", "x");
    }

    /// [`step_from_any_state`] on the requirements.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_requires()
    {
        step_from_any_state("requires", "a b");
        step_from_any_state("requires", "b a");
        step_from_any_state("requires", "A");
        step_from_any_state("requires", "a p");
    }

    /// [`step_from_any_state`] on the memory bound and the services' share.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_memory()
    {
        step_from_any_state("memory_max", "none");
        step_from_any_state("memory_max", "10M");
        step_from_any_state("memory_max", "x");
        step_from_any_state("services_share", "none");
        step_from_any_state("services_share", "10M");
        step_from_any_state("services_share", "x");
    }

    /// [`step_from_any_state`] on the restart limit and backoff.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_restart()
    {
        step_from_any_state("restart_limit", "1");
        step_from_any_state("restart_limit", "0");
        step_from_any_state("restart_limit", "101");
        step_from_any_state("restart_limit", "x");
        step_from_any_state("restart_backoff", "10ms");
        step_from_any_state("restart_backoff", "0ms");
        step_from_any_state("restart_backoff", "x");
    }

    /// [`step_from_any_state`] on the hangup grace, the private image and
    /// the persistence.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_grace_and_image()
    {
        step_from_any_state("hangup_grace", "1s");
        step_from_any_state("hangup_grace", "x");
        step_from_any_state("private_image", "yes");
        step_from_any_state("private_image", "no");
        step_from_any_state("private_image", "x");
        step_from_any_state("persist", "owner");
        step_from_any_state("persist", "none");
        step_from_any_state("persist", "x");
    }

    /// [`step_from_any_state`] on the debug and core opt-out.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_debug_opt_out()
    {
        step_from_any_state("debug_opt_out", "yes");
        step_from_any_state("debug_opt_out", "no");
        step_from_any_state("debug_opt_out", "x");
    }

    /// [`step_from_any_state`] on the unsealed mark.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_unsealed()
    {
        step_from_any_state("unsealed", "yes");
        step_from_any_state("unsealed", "no");
        step_from_any_state("unsealed", "x");
    }

    /// [`step_from_any_state`] on the log scope: taken, as a list of names, and
    /// refused.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_log_scope()
    {
        step_from_any_state("log_scope", "own");
        step_from_any_state("log_scope", "sessions a b");
        step_from_any_state("log_scope", "x");
    }

    /// [`step_from_any_state`] on the seeds and the leader's exit.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_seeds_and_on_exit()
    {
        step_from_any_state("seeds", "logd.query");
        step_from_any_state("seeds", "a");
        step_from_any_state("on_exit", "end");
        step_from_any_state("on_exit", "shutdown");
        step_from_any_state("on_exit", "x");
    }

    /// [`step_from_any_state`] on the trust list: taken, out of order, a word
    /// of no scope, and without `system`. The bound covers the longest value,
    /// `system machine owner`, 20 bytes, besides the walk of [`KEYS`].
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_trust()
    {
        step_from_any_state("trust", "system machine owner");
        step_from_any_state("trust", "machine system");
        step_from_any_state("trust", "system x");
        step_from_any_state("trust", "owner");
    }

    /// [`step_from_any_state`] on the endpoints served and used.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_endpoints_and_uses()
    {
        step_from_any_state("endpoints", "a");
        step_from_any_state("endpoints", "A");
        step_from_any_state("uses", "a:b");
        step_from_any_state("uses", "p:b");
        step_from_any_state("uses", "a");
    }

    /// [`step_from_any_state`] on the restart shape of the endpoints.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_endpoint_restart()
    {
        step_from_any_state("endpoint_restart", "keep");
        step_from_any_state("endpoint_restart", "revoke");
        step_from_any_state("endpoint_restart", "x");
    }

    /// [`step_from_any_state`] on the clients: taken, out of order, a name
    /// of no form, and the profile's own name.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_clients()
    {
        step_from_any_state("clients", "a b");
        step_from_any_state("clients", "b a");
        step_from_any_state("clients", "A");
        step_from_any_state("clients", "a p");
    }

    /// [`step_from_any_state`] on what the profile's sessions administer.
    #[kani::proof]
    #[kani::unwind(24)]
    fn profile_step_holds_on_administration()
    {
        step_from_any_state("administration", "none");
        step_from_any_state("administration", "machine");
        step_from_any_state("administration", "x");
    }

    /// The end check on any state: any lines set, a leader or none, either
    /// preset and start, any memory, restart and grace values. The bound
    /// covers the comparison of the profile's name and leader, of 2 bytes at
    /// most.
    #[kani::proof]
    #[kani::unwind(4)]
    fn profile_finish_holds_on_any_state()
    {
        let fields = Fields {
            lines: kani::any(),
            leader: kani::any::<bool>().then_some(Leader {
                identifier: "a.b",
                entry: "a",
            }),
            preset: if kani::any()
            {
                Preset::Server
            }
            else
            {
                Preset::Interactive
            },
            start: if kani::any()
            {
                Start::Boot
            }
            else
            {
                Start::Open
            },
            requires: "",
            endpoints: if kani::any() { "a" } else { "" },
            uses: "",
            endpoint_restart: if kani::any()
            {
                EndpointRestart::Revoke
            }
            else
            {
                EndpointRestart::Keep
            },
            clients: if kani::any() { "a" } else { "" },
            persist: if kani::any()
            {
                Persist::None
            }
            else
            {
                Persist::Owner
            },
            memory_max: kani::any(),
            services_share: kani::any(),
            restart_limit: kani::any(),
            restart_backoff_ms: kani::any(),
            hangup_grace_ms: kani::any(),
            private_image: kani::any(),
            debug_opt_out: kani::any(),
            unsealed: kani::any(),
            sets: "",
            seeds: kani::any(),
            on_exit: if kani::any()
            {
                OnExit::Shutdown
            }
            else
            {
                OnExit::End
            },
            trust: kani::any::<bool>().then(|| Trust {
                machine: kani::any(),
                owner: kani::any(),
            }),
            log_scope: "",
            administration: if kani::any()
            {
                Administration::Machine
            }
            else
            {
                Administration::None
            },
        };
        property::profile_finish_holds("p", &fields);
    }
}
