// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/policy.rs

//! The decoder of image policy, `/system/config/sessiond/policy.conf`: which
//! profiles each interface may open, each profile's rank, the clamp on the
//! shutdown grace (docs/session-supervision.md § Profiles), and the roots
//! whose provisioning statements the machine accepts, with the counts of
//! roots their trust directories may give (docs/signing.md § Scopes), and
//! the ceiling on what an admitted statement configures: the sections it may
//! carry and the fields its machine profiles may set.
//!
//! [`decode`] walks the file's lines with [`step`] over a [`Seen`]
//! record. The lines of one prefix (`interface.<id>`, `rank.<profile>`,
//! `clients.<profile>`, `recovery.<id>`) are strictly ascending by the name
//! the key carries, so none repeats and the step keeps only the last name of
//! each. A `clients.<profile>` line
//! names the profiles of another owner whose sessions may be clients of the
//! endpoints `<profile>` declares. A `recovery.<id>` line names the
//! profile sessiond opens for the interface `<id>` in place of one that uses
//! owner storage while no mount is at `/data/owners`, its recovery console. A
//! decoded [`Policy`] keeps the
//! validated text and walks it again for each binding and rank it is asked
//! for. The keys, their values and defaults, and the refusals, are the
//! formats document's § Image policy (services/sessiond/docs/configuration.md).

use ipc::procmgr_labels::{INDEX_ADMIT_MAX, TRUST_COUNT_MAX};
use svc_grammar::{Entry, MissingEquals};

use crate::profile::{Persist, Profile, Start};
use crate::value::{self, ListFault, tokens};
use crate::{Error, ErrorKind, at};

/// The prefix of the key that binds an interface to the profiles it may
/// open: `interface.<id> = <profile> ...`.
pub const INTERFACE_PREFIX: &str = "interface.";

/// The prefix of the key that ranks a profile: `rank.<profile> = <r>`.
pub const RANK_PREFIX: &str = "rank.";

/// The prefix of the key that admits the profiles whose sessions may be
/// clients of a server profile's endpoints: `clients.<profile> = <client> ...`.
pub const CLIENTS_PREFIX: &str = "clients.";

/// The prefix of the key that names an interface's recovery console:
/// `recovery.<id> = <profile>`.
pub const RECOVERY_PREFIX: &str = "recovery.";

/// The key of the clamp on every profile's shutdown grace.
pub const SHUTDOWN_GRACE_MAX_KEY: &str = "shutdown_grace_max";

/// The key that names the roots whose provisioning statements the machine
/// accepts: `machine-config = admit [local] <pin> ...`.
pub const MACHINE_CONFIG_KEY: &str = "machine-config";

/// The word that opens `machine-config`'s value, before its pins.
pub const ADMIT: &str = "admit";

/// The word of `machine-config`'s value after [`ADMIT`], before its pins,
/// that admits the machine's local root: the boot trust store's anchor marked
/// `MACHINE_LOCAL` (`procmgr_labels::INDEX_ADMIT_LOCAL`).
pub const LOCAL: &str = "local";

/// The key of the most trust files an admitted statement's `trust/`
/// directory may hold: `machine-config.trust = <n>`.
pub const MACHINE_TRUST_KEY: &str = "machine-config.trust";

/// The key of the most trust files an owner's trust directory may hold:
/// `owner-trust.trust = <n>`.
pub const OWNER_TRUST_KEY: &str = "owner-trust.trust";

/// The key of the configuration sections an admitted statement may carry:
/// `machine-config.sections = <section> ...`, of [`SECTIONS`].
pub const MACHINE_SECTIONS_KEY: &str = "machine-config.sections";

/// The sections `machine-config.sections` may name: a statement's machine
/// grants, its machine profiles and its spaces.
pub const SECTIONS: [&str; 3] = ["grants", "profiles", "spaces"];

/// The key of the image profile fields a machine profile may set:
/// `machine-config.profile-fields = <key> ...`, each a key of
/// `profile::KEYS` but [`TEST_ONLY_FIELD`].
pub const MACHINE_PROFILE_FIELDS_KEY: &str = "machine-config.profile-fields";

/// The image profile field no machine profile may set: the test seeds,
/// which only a test image's profiles name. `owner` is no profile field
/// at all (`profile::OWNER_KEY`).
pub const TEST_ONLY_FIELD: &str = "seeds";

/// What a list of image policy's `machine-config` ceiling bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ceiling
{
    /// `machine-config.sections`: the sections a statement may carry.
    Sections,
    /// `machine-config.profile-fields`: the fields a machine profile may
    /// set.
    ProfileFields,
}

/// One line of image policy, read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line<'a>
{
    /// `interface.<id> = <profile> ...`: the id and the validated list.
    Interface
    {
        /// The interface's id.
        id: &'a str,
        /// The profiles it may open, ascending.
        profiles: &'a str,
    },
    /// `rank.<profile> = <r>`.
    Rank
    {
        /// The profile ranked.
        profile: &'a str,
        /// Its rank `r`.
        rank: u32,
    },
    /// `shutdown_grace_max = <time>`, in milliseconds.
    ShutdownGraceMax(u64),
    /// `clients.<profile> = <client> ...`: the server profile and the
    /// validated list of the profiles admitted as its clients.
    Clients
    {
        /// The server profile.
        profile: &'a str,
        /// The profiles admitted, ascending.
        clients: &'a str,
    },
    /// `recovery.<id> = <profile>`: the id and its recovery console.
    Recovery
    {
        /// The interface's id.
        id: &'a str,
        /// The profile opened for it in place of one that uses owner
        /// storage while no mount is at `/data/owners`.
        profile: &'a str,
    },
    /// `machine-config = admit [local] <pin> ...`: the validated value, the
    /// word [`ADMIT`], then [`LOCAL`] or not, then up to
    /// `procmgr_labels::INDEX_ADMIT_MAX` pins, ascending, at least one
    /// without [`LOCAL`].
    MachineConfig(&'a str),
    /// `machine-config.trust = <n>`, at most `procmgr_labels::TRUST_COUNT_MAX`.
    MachineTrust(u64),
    /// `owner-trust.trust = <n>`, at most `procmgr_labels::TRUST_COUNT_MAX`.
    OwnerTrust(u64),
    /// `machine-config.sections = <section> ...` or
    /// `machine-config.profile-fields = <key> ...`: the validated list,
    /// ascending.
    Ceiling
    {
        /// Which list.
        of: Ceiling,
        /// Its names.
        names: &'a str,
    },
}

/// Read one line of image policy.
///
/// # Errors
/// [`ErrorKind::UnknownKey`] for a key of no form; [`ErrorKind::KeyName`]
/// for a prefix whose name is not of the name form; [`ErrorKind::Value`] for
/// a value outside its key's form; [`ErrorKind::Order`] for a list of
/// profiles out of order; [`ErrorKind::SelfClient`] for a `clients.<profile>`
/// list that names `<profile>`. A `recovery.<id>` value is one name. A
/// `machine-config` value is [`ADMIT`], then [`LOCAL`] or not, then up to
/// `procmgr_labels::INDEX_ADMIT_MAX` pins (`value::pins`), at least one
/// without [`LOCAL`], refused [`ErrorKind::Order`] when they are out of
/// order; a count is a decimal of
/// at most `procmgr_labels::TRUST_COUNT_MAX`. A ceiling's list is a list of
/// names, each of [`SECTIONS`] or of the image profile's keys but
/// [`TEST_ONLY_FIELD`], refused [`ErrorKind::Order`] out of order.
pub fn line<'a>(key: &'a str, value: &'a str) -> Result<Line<'a>, ErrorKind>
{
    if let Some(id) = key.strip_prefix(INTERFACE_PREFIX)
    {
        if !value::is_name(id.as_bytes())
        {
            return Err(ErrorKind::KeyName);
        }
        value::names(value).map_err(|fault| match fault
        {
            ListFault::Form => ErrorKind::Value("interface"),
            ListFault::Order => ErrorKind::Order,
        })?;
        return Ok(Line::Interface {
            id,
            profiles: value,
        });
    }
    if let Some(profile) = key.strip_prefix(RANK_PREFIX)
    {
        if !value::is_name(profile.as_bytes())
        {
            return Err(ErrorKind::KeyName);
        }
        let rank = value::decimal(value.as_bytes())
            .and_then(|rank| u32::try_from(rank).ok())
            .ok_or(ErrorKind::Value("rank"))?;
        return Ok(Line::Rank { profile, rank });
    }
    if let Some(profile) = key.strip_prefix(CLIENTS_PREFIX)
    {
        if !value::is_name(profile.as_bytes())
        {
            return Err(ErrorKind::KeyName);
        }
        value::names(value).map_err(|fault| match fault
        {
            ListFault::Form => ErrorKind::Value("clients"),
            ListFault::Order => ErrorKind::Order,
        })?;
        if tokens(value).any(|client| client == profile)
        {
            return Err(ErrorKind::SelfClient);
        }
        return Ok(Line::Clients {
            profile,
            clients: value,
        });
    }
    if let Some(id) = key.strip_prefix(RECOVERY_PREFIX)
    {
        if !value::is_name(id.as_bytes())
        {
            return Err(ErrorKind::KeyName);
        }
        if !value::is_name(value.as_bytes())
        {
            return Err(ErrorKind::Value("recovery"));
        }
        return Ok(Line::Recovery { id, profile: value });
    }
    if key == SHUTDOWN_GRACE_MAX_KEY
    {
        return value::time_ms(value.as_bytes())
            .map(Line::ShutdownGraceMax)
            .ok_or(ErrorKind::Value(SHUTDOWN_GRACE_MAX_KEY));
    }
    if key == MACHINE_CONFIG_KEY
    {
        return admit(value).map(|()| Line::MachineConfig(value));
    }
    if key == MACHINE_TRUST_KEY
    {
        return count(value)
            .map(Line::MachineTrust)
            .ok_or(ErrorKind::Value(MACHINE_TRUST_KEY));
    }
    if key == OWNER_TRUST_KEY
    {
        return count(value)
            .map(Line::OwnerTrust)
            .ok_or(ErrorKind::Value(OWNER_TRUST_KEY));
    }
    if key == MACHINE_SECTIONS_KEY
    {
        return ceiling(value, MACHINE_SECTIONS_KEY, |name| SECTIONS.contains(&name)).map(|()| {
            Line::Ceiling {
                of: Ceiling::Sections,
                names: value,
            }
        });
    }
    if key == MACHINE_PROFILE_FIELDS_KEY
    {
        let field = |name: &str| name != TEST_ONLY_FIELD && crate::profile::KEYS.contains(&name);
        return ceiling(value, MACHINE_PROFILE_FIELDS_KEY, field).map(|()| Line::Ceiling {
            of: Ceiling::ProfileFields,
            names: value,
        });
    }
    Err(ErrorKind::UnknownKey)
}

/// Check `value` is a ceiling's list: a list of names (`value::names`),
/// each one `allowed` takes.
fn ceiling(value: &str, key: &'static str, allowed: impl Fn(&str) -> bool)
-> Result<(), ErrorKind>
{
    value::names(value).map_err(|fault| match fault
    {
        ListFault::Form => ErrorKind::Value(key),
        ListFault::Order => ErrorKind::Order,
    })?;
    if tokens(value).all(allowed)
    {
        Ok(())
    }
    else
    {
        Err(ErrorKind::Value(key))
    }
}

/// Check `value` is of `machine-config`'s form: the word [`ADMIT`], then
/// [`LOCAL`] or not, then a list of pins (`value::pins`) of at most
/// `procmgr_labels::INDEX_ADMIT_MAX`, which may be empty after [`LOCAL`].
fn admit(value: &str) -> Result<(), ErrorKind>
{
    let form = ErrorKind::Value(MACHINE_CONFIG_KEY);
    let mut words = tokens(value);
    if words.next() != Some(ADMIT)
    {
        return Err(form);
    }
    let mut after = tokens(words.rest());
    let pins = match after.next()
    {
        Some(LOCAL) if after.clone().next().is_none() => return Ok(()),
        Some(LOCAL) => after.rest(),
        _ => words.rest(),
    };
    match value::pins(pins)
    {
        Ok(pins) if pins <= INDEX_ADMIT_MAX => Ok(()),
        Ok(_) | Err(ListFault::Form) => Err(form),
        Err(ListFault::Order) => Err(ErrorKind::Order),
    }
}

/// The count `value` writes: a decimal of at most `procmgr_labels::TRUST_COUNT_MAX`.
fn count(value: &str) -> Option<u64>
{
    value::decimal(value.as_bytes()).filter(|&count| count <= TRUST_COUNT_MAX)
}

/// What the lines of image policy have set so far: [`step`]'s state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen<'a>
{
    /// The id of the last `interface.<id>` line.
    pub interface: Option<&'a str>,
    /// The profile of the last `rank.<profile>` line.
    pub rank: Option<&'a str>,
    /// The profile of the last `clients.<profile>` line.
    pub clients: Option<&'a str>,
    /// The id of the last `recovery.<id>` line.
    pub recovery: Option<&'a str>,
    /// `shutdown_grace_max`, once set.
    pub shutdown_grace_max_ms: Option<u64>,
    /// `machine-config`'s value, once set.
    pub machine_config: Option<&'a str>,
    /// `machine-config.trust`, once set.
    pub machine_trust: Option<u64>,
    /// `owner-trust.trust`, once set.
    pub owner_trust: Option<u64>,
    /// `machine-config.sections`, once set.
    pub machine_sections: Option<&'a str>,
    /// `machine-config.profile-fields`, once set.
    pub machine_profile_fields: Option<&'a str>,
}

/// Take one line of image policy into `seen`.
///
/// # Errors
/// [`line`]'s refusals; [`ErrorKind::Order`] for an `interface.<id>`,
/// `rank.<profile>`, `clients.<profile>` or `recovery.<id>` line whose
/// name is not above the last of its prefix;
/// [`ErrorKind::Repeated`] for a second `shutdown_grace_max`,
/// `machine-config`, `machine-config.trust`, `owner-trust.trust`,
/// `machine-config.sections` or `machine-config.profile-fields`; each at
/// the line.
pub fn step<'a>(seen: &mut Seen<'a>, entry: Entry<'a>) -> Result<(), Error>
{
    let refuse = at(entry.line);
    match line(entry.key, entry.value).map_err(refuse)?
    {
        Line::Interface { id, .. } => ascend(&mut seen.interface, id).map_err(refuse),
        Line::Rank { profile, .. } => ascend(&mut seen.rank, profile).map_err(refuse),
        Line::Clients { profile, .. } => ascend(&mut seen.clients, profile).map_err(refuse),
        Line::Recovery { id, .. } => ascend(&mut seen.recovery, id).map_err(refuse),
        Line::ShutdownGraceMax(ms) => once(&mut seen.shutdown_grace_max_ms, ms).map_err(refuse),
        Line::MachineConfig(admit) => once(&mut seen.machine_config, admit).map_err(refuse),
        Line::MachineTrust(count) => once(&mut seen.machine_trust, count).map_err(refuse),
        Line::OwnerTrust(count) => once(&mut seen.owner_trust, count).map_err(refuse),
        Line::Ceiling {
            of: Ceiling::Sections,
            names,
        } => once(&mut seen.machine_sections, names).map_err(refuse),
        Line::Ceiling {
            of: Ceiling::ProfileFields,
            names,
        } => once(&mut seen.machine_profile_fields, names).map_err(refuse),
    }
}

/// Set a key that takes one line, when no line set it before.
fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), ErrorKind>
{
    if slot.is_some()
    {
        return Err(ErrorKind::Repeated);
    }
    *slot = Some(value);
    Ok(())
}

/// Make `name` the last of its prefix, when it is above the last.
fn ascend<'a>(last: &mut Option<&'a str>, name: &'a str) -> Result<(), ErrorKind>
{
    if last.is_some_and(|last| last >= name)
    {
        return Err(ErrorKind::Order);
    }
    *last = Some(name);
    Ok(())
}

/// Decoded image policy: the validated text, walked again for each answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy<'a>
{
    /// The validated text.
    text: &'a str,
    /// `shutdown_grace_max` in milliseconds; when the key is absent,
    /// `sessiond_labels::SHUTDOWN_GRACE_CEILING_MS`, which clamps the grace
    /// in any case.
    pub shutdown_grace_max_ms: u64,
    /// The provisioning statements the machine accepts: `None` with no
    /// `machine-config` line, when sessiond opens none.
    pub machine: Option<MachineConfig<'a>>,
}

/// Image policy's admission of provisioning statements: the roots a
/// statement may be signed under and the two counts, which sessiond passes
/// procmgr in `OPEN_INDEX` (docs/signing.md § Scopes), and the ceiling on
/// what an admitted statement configures: the sections it may carry and the
/// fields its machine profiles may set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachineConfig<'a>
{
    /// `machine-config`'s validated value.
    pub(crate) admit: &'a str,
    /// `machine-config.trust`: the most trust files the statement's
    /// `trust/` directory may hold; 0 with no line.
    pub trust: u64,
    /// `owner-trust.trust`: the most trust files an owner's trust directory
    /// may hold; 0 with no line.
    pub owner_trust: u64,
    /// `machine-config.sections`'s validated list; empty with no line.
    pub(crate) sections: &'a str,
    /// `machine-config.profile-fields`'s validated list; empty with no
    /// line.
    pub(crate) profile_fields: &'a str,
}

impl MachineConfig<'_>
{
    /// Whether an admitted statement may carry the section `section`, of
    /// [`SECTIONS`]: `machine-config.sections` names it. With no line it
    /// may carry none.
    #[must_use]
    pub fn admits_section(&self, section: &str) -> bool
    {
        tokens(self.sections).any(|name| name == section)
    }

    /// Whether a machine profile may set the field `key`:
    /// `machine-config.profile-fields` names it. With no line it may set
    /// none.
    #[must_use]
    pub fn admits_profile_field(&self, key: &str) -> bool
    {
        tokens(self.profile_fields).any(|name| name == key)
    }

    /// Whether the machine's local root is admitted: the value names
    /// [`LOCAL`].
    #[must_use]
    pub fn local(&self) -> bool
    {
        tokens(self.admit).nth(1) == Some(LOCAL)
    }

    /// The admitted pins in an array, ascending, and how many there are: up
    /// to `procmgr_labels::INDEX_ADMIT_MAX`, at least one unless
    /// [`Self::local`], the form `procmgr_labels::OpenIndexRequest::new`
    /// takes.
    #[must_use]
    pub fn pins(&self) -> ([[u8; 64]; INDEX_ADMIT_MAX], usize)
    {
        let mut pins = [[0u8; 64]; INDEX_ADMIT_MAX];
        let mut count = 0usize;
        let admitted = tokens(self.admit)
            .skip(1)
            .filter_map(|word| value::pin(word.as_bytes()));
        for (slot, pin) in pins.iter_mut().zip(admitted)
        {
            *slot = pin;
            count = count.saturating_add(1);
        }
        (pins, count)
    }
}

/// Decode image policy from its file's `bytes`.
///
/// # Errors
/// The first [`Error`]: the file's alphabet and length ([`crate::text`]),
/// then each line's in order ([`step`]); then
/// [`ErrorKind::WithoutAdmit`] at line 0 for a count or a ceiling's list
/// with no `machine-config` line.
pub fn decode(bytes: &[u8]) -> Result<Policy<'_>, Error>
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
    let machine = match seen.machine_config
    {
        Some(admit) => Some(MachineConfig {
            admit,
            trust: seen.machine_trust.unwrap_or(0),
            owner_trust: seen.owner_trust.unwrap_or(0),
            sections: seen.machine_sections.unwrap_or(""),
            profile_fields: seen.machine_profile_fields.unwrap_or(""),
        }),
        None if seen.machine_trust.is_some()
            || seen.owner_trust.is_some()
            || seen.machine_sections.is_some()
            || seen.machine_profile_fields.is_some() =>
        {
            return Err(Error {
                line: 0,
                kind: ErrorKind::WithoutAdmit,
            });
        }
        None => None,
    };
    Ok(Policy {
        text,
        shutdown_grace_max_ms: seen
            .shutdown_grace_max_ms
            .unwrap_or(ipc::sessiond_labels::SHUTDOWN_GRACE_CEILING_MS),
        machine,
    })
}

impl<'a> Policy<'a>
{
    /// Every line of the validated text, read.
    pub fn lines(&self) -> impl Iterator<Item = Line<'a>>
    {
        svc_grammar::entries(self.text)
            .filter_map(Result::ok)
            .filter_map(|entry| line(entry.key, entry.value).ok())
    }

    /// Each interface image policy binds, ascending by id, with the profiles
    /// it may open.
    pub fn interfaces(&self) -> impl Iterator<Item = (&'a str, impl Iterator<Item = &'a str>)>
    {
        self.lines().filter_map(|line| match line
        {
            Line::Interface { id, profiles } => Some((id, tokens(profiles))),
            Line::Rank { .. }
            | Line::ShutdownGraceMax(_)
            | Line::Clients { .. }
            | Line::Recovery { .. }
            | Line::MachineConfig(_)
            | Line::MachineTrust(_)
            | Line::OwnerTrust(_)
            | Line::Ceiling { .. } => None,
        })
    }

    /// Whether the interface `id` may open the profile `profile`: an
    /// interface no line binds opens none.
    #[must_use]
    pub fn binds(&self, id: &str, profile: &str) -> bool
    {
        self.interfaces()
            .any(|(bound, mut profiles)| bound == id && profiles.any(|p| p == profile))
    }

    /// Whether any interface may open the profile `profile`.
    #[must_use]
    pub fn binds_any(&self, profile: &str) -> bool
    {
        self.interfaces()
            .any(|(_, mut profiles)| profiles.any(|p| p == profile))
    }

    /// The rank `r` of the profile `profile`: its `rank.<profile>` line's,
    /// or 0 when none ranks it.
    #[must_use]
    pub fn rank(&self, profile: &str) -> u32
    {
        self.lines()
            .find_map(|line| match line
            {
                Line::Rank {
                    profile: ranked,
                    rank,
                } => (ranked == profile).then_some(rank),
                Line::Interface { .. }
                | Line::ShutdownGraceMax(_)
                | Line::Clients { .. }
                | Line::Recovery { .. }
                | Line::MachineConfig(_)
                | Line::MachineTrust(_)
                | Line::OwnerTrust(_)
                | Line::Ceiling { .. } => None,
            })
            .unwrap_or(0)
    }

    /// Whether image policy admits the profile `client` as a client of the
    /// endpoints of the profile `server`, whose owner is another: the
    /// `clients.<server>` line names it. Image policy admits no client of
    /// another owner to a server no line names; the server's own `clients`
    /// may ([`crate::set::serves`]; docs/session-supervision.md
    /// § Per-session endpoints).
    #[must_use]
    pub fn admits(&self, server: &str, client: &str) -> bool
    {
        self.lines().any(|line| match line
        {
            Line::Clients { profile, clients } =>
            {
                profile == server && tokens(clients).any(|c| c == client)
            }
            Line::Interface { .. }
            | Line::Rank { .. }
            | Line::ShutdownGraceMax(_)
            | Line::Recovery { .. }
            | Line::MachineConfig(_)
            | Line::MachineTrust(_)
            | Line::OwnerTrust(_)
            | Line::Ceiling { .. } => false,
        })
    }

    /// The recovery console of the interface `id`: the profile its
    /// `recovery.<id>` line names, or `None` when no line names one
    /// (docs/session-supervision.md § Session end, Loss of owners' storage).
    #[must_use]
    pub fn recovery(&self, id: &str) -> Option<&'a str>
    {
        self.lines().find_map(|line| match line
        {
            Line::Recovery {
                id: recovered,
                profile,
            } => (recovered == id).then_some(profile),
            Line::Interface { .. }
            | Line::Rank { .. }
            | Line::ShutdownGraceMax(_)
            | Line::Clients { .. }
            | Line::MachineConfig(_)
            | Line::MachineTrust(_)
            | Line::OwnerTrust(_)
            | Line::Ceiling { .. } => None,
        })
    }

    /// Whether a `recovery.<id>` line names the profile `profile`.
    #[must_use]
    pub fn recovers_any(&self, profile: &str) -> bool
    {
        self.lines().any(|line| match line
        {
            Line::Recovery {
                profile: recovery, ..
            } => recovery == profile,
            Line::Interface { .. }
            | Line::Rank { .. }
            | Line::ShutdownGraceMax(_)
            | Line::Clients { .. }
            | Line::MachineConfig(_)
            | Line::MachineTrust(_)
            | Line::OwnerTrust(_)
            | Line::Ceiling { .. } => false,
        })
    }
}

/// The part of `sessiond_labels::SHUTDOWN_GRACE_CEILING_MS` the shutdown step
/// keeps after its grace, in milliseconds: the time to end each session
/// still running, its leader and its view service destroyed through procmgr,
/// its view service's four endpoints and its other parents revoked and its
/// nodes released, the session-scratch node among them, and to reply, before
/// pwrmgr's deadline on `END_SESSIONS` passes; about 100 sessions
/// (docs/limits.md, sessiond's `SHUTDOWN_DESTROY_MARGIN_MS`). The grace is clamped to the ceiling
/// less this margin, and the step's deadline runs from its start
/// (docs/session-supervision.md § Session end, Shutdown).
pub const SHUTDOWN_DESTROY_MARGIN_MS: u64 = 500;

const _: () = assert!(
    0 < SHUTDOWN_DESTROY_MARGIN_MS
        && SHUTDOWN_DESTROY_MARGIN_MS < ipc::sessiond_labels::SHUTDOWN_GRACE_CEILING_MS,
    "the destroy margin is empty or leaves no grace within the shutdown step's ceiling"
);

/// How long the shutdown step waits for the sessions of `profile` to end,
/// in milliseconds from the step's start: the profile's `hangup_grace`,
/// clamped to image policy's `shutdown_grace_max` and to
/// `sessiond_labels::SHUTDOWN_GRACE_CEILING_MS` less
/// [`SHUTDOWN_DESTROY_MARGIN_MS`]
/// (docs/session-supervision.md § Session end, Shutdown).
#[must_use]
pub fn shutdown_grace_ms(profile: &Profile<'_>, policy: &Policy<'_>) -> u64
{
    profile
        .hangup_grace_ms
        .min(policy.shutdown_grace_max_ms)
        .min(ipc::sessiond_labels::SHUTDOWN_GRACE_CEILING_MS - SHUTDOWN_DESTROY_MARGIN_MS)
}

/// Why sessiond refuses a profile against image policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conflict
{
    /// A profile that starts at boot is bound to an interface, or is an
    /// interface's recovery console: a boot session has no interface to
    /// hand its leader's streams, and an interface's open of it would start
    /// a second session outside its restart limit (docs/session-supervision.md § Profiles, Validation at
    /// load).
    BootProfileBound,
    /// A recovery console uses owner storage (`persist = owner`): sessiond
    /// opens it only while no mount is at `/data/owners`, when such a
    /// session cannot start (docs/session-supervision.md § Profiles).
    RecoveryUsesOwnerStorage,
}

/// Judge `profile` against `policy`: the rule of validation at load that
/// spans the two files.
///
/// # Errors
/// [`Conflict::BootProfileBound`] when `profile` starts at boot and an
/// `interface.<id>` or `recovery.<id>` line of `policy` names it;
/// [`Conflict::RecoveryUsesOwnerStorage`] when a `recovery.<id>` line
/// names it and it uses owner storage.
pub fn check_profile(profile: &Profile<'_>, policy: &Policy<'_>) -> Result<(), Conflict>
{
    let recovery = policy.recovers_any(profile.name);
    if profile.start == Start::Boot && (policy.binds_any(profile.name) || recovery)
    {
        return Err(Conflict::BootProfileBound);
    }
    if recovery && profile.persist == Persist::Owner
    {
        return Err(Conflict::RecoveryUsesOwnerStorage);
    }
    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::profile;

    const CEILING: u64 = ipc::sessiond_labels::SHUTDOWN_GRACE_CEILING_MS;
    const LIMIT: u64 = CEILING - SHUTDOWN_DESTROY_MARGIN_MS;

    fn refusal(text: &str) -> (usize, ErrorKind)
    {
        let error = decode(text.as_bytes()).unwrap_err();
        (error.line, error.kind)
    }

    const POLICY: &str = "# the default image\n\
                          interface.console = console recovery\n\
                          interface.rshd = remote\n\
                          rank.console = 7\n\
                          rank.remote = 4294967295\n\
                          shutdown_grace_max = 1500ms\n";

    // Defect caught: a client admitted to a server whose line does not name
    // it, an admission read across servers, or a profile admitted as its own
    // client.
    #[test]
    fn a_server_admits_only_the_clients_its_line_names()
    {
        let policy = decode(b"clients.db = app web\nclients.log = app\n").unwrap();
        assert!(policy.admits("db", "app"));
        assert!(policy.admits("db", "web"));
        assert!(policy.admits("log", "app"));
        assert!(!policy.admits("log", "web"));
        assert!(!policy.admits("web", "db"));
        assert!(!policy.admits("srv", "app"));
        assert_eq!(refusal("clients.db = db\n"), (1, ErrorKind::SelfClient));
        assert_eq!(refusal("clients.db = web app\n"), (1, ErrorKind::Order));
        assert_eq!(
            refusal("clients.log = a\nclients.db = a\n"),
            (2, ErrorKind::Order)
        );
        assert_eq!(refusal("clients.Db = a\n"), (1, ErrorKind::KeyName));
        assert_eq!(refusal("clients.db = \n"), (1, ErrorKind::Value("clients")));
    }

    // Defect caught: an interface opening a profile no line binds to it, or
    // a binding read across interfaces, so a peer opens another profile's
    // owner.
    #[test]
    fn an_interface_opens_only_the_profiles_its_line_binds()
    {
        let policy = decode(POLICY.as_bytes()).unwrap();
        assert!(policy.binds("console", "console"));
        assert!(policy.binds("console", "recovery"));
        assert!(policy.binds("rshd", "remote"));
        assert!(!policy.binds("rshd", "console"));
        assert!(!policy.binds("console", "remote"));
        assert!(!policy.binds("seat0", "console"));
        assert!(policy.binds_any("remote"));
        assert!(!policy.binds_any("server"));
        let ids: Vec<_> = policy
            .interfaces()
            .map(|(id, profiles)| (id, profiles.collect::<Vec<_>>()))
            .collect();
        assert_eq!(
            ids,
            [
                ("console", vec!["console", "recovery"]),
                ("rshd", vec!["remote"])
            ]
        );
        let empty = decode(b"").unwrap();
        assert!(!empty.binds("console", "console"));
    }

    // Defect caught: a rank read from another profile's line, or an unranked
    // profile ranked above 0, so oomd's order among sessions is not image
    // policy's.
    #[test]
    fn a_profile_ranks_by_its_line_and_zero_without_one()
    {
        let policy = decode(POLICY.as_bytes()).unwrap();
        assert_eq!(policy.rank("console"), 7);
        assert_eq!(policy.rank("remote"), u32::MAX);
        assert_eq!(policy.rank("recovery"), 0);
        assert_eq!(
            refusal("rank.a = 4294967296\n"),
            (1, ErrorKind::Value("rank"))
        );
        assert_eq!(refusal("rank.a = 07\n"), (1, ErrorKind::Value("rank")));
    }

    // Defect caught: the shutdown wait past image policy's clamp or past the
    // ceiling less the destroy margin, so pwrmgr goes on while sessions still
    // run, or a wait longer than the profile asks.
    #[test]
    fn the_shutdown_grace_is_clamped_to_shutdown_grace_max_and_to_the_ceiling()
    {
        let profile_of = |grace: &str| {
            profile::decode(
                b"p",
                format!("leader = app test.seraph.a main\nhangup_grace = {grace}\n")
                    .as_bytes()
                    .to_vec()
                    .leak(),
            )
            .unwrap()
        };
        let clamped = decode(b"shutdown_grace_max = 1500ms\n").unwrap();
        let unclamped = decode(b"").unwrap();
        let wide = decode(b"shutdown_grace_max = 60s\n").unwrap();
        assert_eq!(unclamped.shutdown_grace_max_ms, CEILING);
        assert_eq!(shutdown_grace_ms(&profile_of("1s"), &clamped), 1000);
        assert_eq!(shutdown_grace_ms(&profile_of("2s"), &clamped), 1500);
        assert_eq!(shutdown_grace_ms(&profile_of("0ms"), &clamped), 0);
        assert_eq!(shutdown_grace_ms(&profile_of("3600s"), &unclamped), LIMIT);
        assert_eq!(shutdown_grace_ms(&profile_of("30s"), &wide), LIMIT);
    }

    // Defect caught: a grace that fills the ceiling pwrmgr waits for, so the
    // destroys of the leaders left and the reply fall after pwrmgr went on to
    // logd's flush and the power-off.
    #[test]
    fn the_shutdown_grace_leaves_the_destroy_margin_within_the_ceiling()
    {
        let profile_of = |grace: &str| {
            profile::decode(
                b"p",
                format!("leader = app test.seraph.a main\nhangup_grace = {grace}\n")
                    .as_bytes()
                    .to_vec()
                    .leak(),
            )
            .unwrap()
        };
        for policy in [
            "",
            "shutdown_grace_max = 2s\n",
            "shutdown_grace_max = 3600s\n",
        ]
        {
            let policy = decode(policy.as_bytes()).unwrap();
            for grace in ["1999ms", "2s", "3600s"]
            {
                let wait = shutdown_grace_ms(&profile_of(grace), &policy);
                assert!(
                    wait.saturating_add(SHUTDOWN_DESTROY_MARGIN_MS) <= CEILING,
                    "{grace}: {wait} ms"
                );
            }
        }
    }

    // Defect caught: a policy applied in part, a repeated interface or rank
    // line taking the later, or an unknown key ignored.
    #[test]
    fn a_line_at_fault_refuses_the_policy_with_its_line()
    {
        let cases: [(&str, usize, ErrorKind); 12] = [
            (
                "interface.a = x\nmachine-config.admit = x\n",
                2,
                ErrorKind::UnknownKey,
            ),
            ("interface = x\n", 1, ErrorKind::UnknownKey),
            ("interface. = x\n", 1, ErrorKind::KeyName),
            ("rank.Console = 1\n", 1, ErrorKind::KeyName),
            ("interface.a = \n", 1, ErrorKind::Value("interface")),
            ("interface.a = y x\n", 1, ErrorKind::Order),
            ("interface.b = x\ninterface.a = x\n", 2, ErrorKind::Order),
            ("interface.a = x\ninterface.a = y\n", 2, ErrorKind::Order),
            ("rank.a = 1\nrank.a = 2\n", 2, ErrorKind::Order),
            (
                "shutdown_grace_max = 1s\nshutdown_grace_max = 2s\n",
                2,
                ErrorKind::Repeated,
            ),
            (
                "shutdown_grace_max = 2\n",
                1,
                ErrorKind::Value(SHUTDOWN_GRACE_MAX_KEY),
            ),
            ("interface.a = x\nbroken\n", 2, ErrorKind::NoSeparator),
        ];
        for (text, line, kind) in cases
        {
            assert_eq!(refusal(text), (line, kind), "{text:?}");
        }
        // The prefixes ascend apart: an interface line between rank lines.
        decode(b"rank.b = 1\ninterface.a = x\nrank.c = 2\n").unwrap();
    }

    /// A pin of 64 bytes of `byte`, in the pin form.
    fn pin_text(byte: u8) -> String
    {
        format!("{byte:02x}").repeat(64)
    }

    // Defect caught: a statement admitted under a root its line does not
    // name, a pin read in another byte order or spelling, the local root
    // admitted where the line does not name it or refused where it does, a
    // count past what procmgr takes, or a count kept with no statement
    // admitted.
    #[test]
    fn machine_config_admits_the_pins_and_counts_its_lines_state()
    {
        let (a, b) = (pin_text(0x0a), pin_text(0xb1));
        let text = format!(
            "machine-config = admit {a} {b}\nmachine-config.trust = 16\nowner-trust.trust = 0\n"
        );
        let machine = decode(text.as_bytes()).unwrap().machine.unwrap();
        let (pins, count) = machine.pins();
        assert_eq!(count, 2);
        assert_eq!(pins[0], [0x0a; 64]);
        assert_eq!(pins[1], [0xb1; 64]);
        assert_eq!((machine.trust, machine.owner_trust), (16, 0));
        let text = format!("machine-config = admit {a}\n");
        let alone = decode(text.as_bytes()).unwrap();
        let machine = alone.machine.unwrap();
        assert_eq!(
            (machine.pins().1, machine.trust, machine.owner_trust),
            (1, 0, 0)
        );
        assert!(!machine.local());
        assert_eq!(decode(b"").unwrap().machine, None);
        let value = ErrorKind::Value(MACHINE_CONFIG_KEY);
        let five: Vec<String> = (1..=5).map(pin_text).collect();
        let cases: [(String, usize, ErrorKind); 12] = [
            (
                format!("machine-config = admit {b} {a}\n"),
                1,
                ErrorKind::Order,
            ),
            (
                format!("machine-config = admit {a} {a}\n"),
                1,
                ErrorKind::Order,
            ),
            (
                format!("machine-config = admit {}\n", five.join(" ")),
                1,
                value,
            ),
            ("machine-config = admit\n".into(), 1, value),
            (format!("machine-config = {a}\n"), 1, value),
            (
                format!("machine-config = admit {}\n", a.to_uppercase()),
                1,
                value,
            ),
            (format!("machine-config = admit {}\n", &a[1..]), 1, value),
            (
                format!("machine-config = admit {a}\nmachine-config = admit {b}\n"),
                2,
                ErrorKind::Repeated,
            ),
            (
                format!("machine-config = admit {a}\nmachine-config.trust = 17\n"),
                2,
                ErrorKind::Value(MACHINE_TRUST_KEY),
            ),
            (
                format!(
                    "machine-config = admit {a}\nowner-trust.trust = 1\nowner-trust.trust = 1\n"
                ),
                3,
                ErrorKind::Repeated,
            ),
            (
                "machine-config.trust = 1\n".into(),
                0,
                ErrorKind::WithoutAdmit,
            ),
            (
                "owner-trust.trust = 01\n".into(),
                1,
                ErrorKind::Value(OWNER_TRUST_KEY),
            ),
        ];
        for (text, line, kind) in cases
        {
            assert_eq!(refusal(&text), (line, kind), "{text:?}");
        }
    }

    // Defect caught: the local root admitted where the line does not name it
    // or refused where it does, `local` taken in another place, case or
    // count, or a line of `local` and pins past what procmgr takes.
    #[test]
    fn machine_config_admits_the_local_root_where_its_line_names_it()
    {
        let (a, b) = (pin_text(0x0a), pin_text(0xb1));
        let text = format!("machine-config = admit local {a}\n");
        let machine = decode(text.as_bytes()).unwrap().machine.unwrap();
        assert!(machine.local());
        assert_eq!((machine.pins().0[0], machine.pins().1), ([0x0a; 64], 1));
        let machine = decode(b"machine-config = admit\tlocal \n")
            .unwrap()
            .machine
            .unwrap();
        assert_eq!((machine.local(), machine.pins().1), (true, 0));
        let value = ErrorKind::Value(MACHINE_CONFIG_KEY);
        let five: Vec<String> = (1..=5).map(pin_text).collect();
        let cases: [(String, usize, ErrorKind); 8] = [
            ("machine-config = local\n".into(), 1, value),
            // `local` once, after `admit` and before the pins, in its case.
            ("machine-config = admit local local\n".into(), 1, value),
            (format!("machine-config = admit {a} local\n"), 1, value),
            (format!("machine-config = local admit {a}\n"), 1, value),
            ("machine-config = admit LOCAL\n".into(), 1, value),
            ("machine-config = admit locals\n".into(), 1, value),
            (
                format!("machine-config = admit local {b} {a}\n"),
                1,
                ErrorKind::Order,
            ),
            (
                format!("machine-config = admit local {}\n", five.join(" ")),
                1,
                value,
            ),
        ];
        for (text, line, kind) in cases
        {
            assert_eq!(refusal(&text), (line, kind), "{text:?}");
        }
    }

    // Defect caught: a statement's section or a machine profile's field
    // admitted that the ceiling does not name, the test seeds or a key of no
    // profile admitted as a field, a ceiling kept with no statement admitted,
    // or a ceiling set twice.
    #[test]
    fn machine_config_bounds_sections_and_profile_fields_to_its_lists()
    {
        let a = pin_text(0x0a);
        let text = format!(
            "machine-config = admit {a}
machine-config.profile-fields = memory_max sets \
             trust
machine-config.sections = grants profiles
"
        );
        let machine = decode(text.as_bytes()).unwrap().machine.unwrap();
        assert!(machine.admits_section("grants") && machine.admits_section("profiles"));
        assert!(!machine.admits_section("spaces"));
        for field in ["memory_max", "sets", "trust"]
        {
            assert!(machine.admits_profile_field(field), "{field}");
        }
        for field in ["leader", "seeds", "owner", "set"]
        {
            assert!(!machine.admits_profile_field(field), "{field}");
        }
        let text = format!(
            "machine-config = admit {a}
"
        );
        let bare = decode(text.as_bytes()).unwrap().machine.unwrap();
        assert!(SECTIONS.iter().all(|section| !bare.admits_section(section)));
        assert!(!bare.admits_profile_field("leader"));
    }

    // Defect caught: a ceiling kept with no statement admitted, a section or
    // a field of no list taken, the test seeds or `owner` taken as a
    // machine profile's field, a list out of order or empty taken, or a
    // ceiling set twice.
    #[test]
    fn a_ceiling_out_of_its_form_is_refused()
    {
        let a = pin_text(0x0a);
        let sections = ErrorKind::Value(MACHINE_SECTIONS_KEY);
        let fields = ErrorKind::Value(MACHINE_PROFILE_FIELDS_KEY);
        let cases: [(String, usize, ErrorKind); 8] = [
            (
                "machine-config.sections = grants
"
                .into(),
                0,
                ErrorKind::WithoutAdmit,
            ),
            (
                "machine-config.profile-fields = sets
"
                .into(),
                0,
                ErrorKind::WithoutAdmit,
            ),
            (
                format!(
                    "machine-config = admit {a}
machine-config.sections = trust
"
                ),
                2,
                sections,
            ),
            (
                format!(
                    "machine-config = admit {a}
machine-config.sections = spaces grants
"
                ),
                2,
                ErrorKind::Order,
            ),
            (
                format!(
                    "machine-config = admit {a}
machine-config.sections =
"
                ),
                2,
                sections,
            ),
            (
                format!(
                    "machine-config = admit {a}
machine-config.profile-fields = seeds
"
                ),
                2,
                fields,
            ),
            (
                format!(
                    "machine-config = admit {a}
machine-config.profile-fields = owner
"
                ),
                2,
                fields,
            ),
            (
                format!(
                    "machine-config = admit {a}
machine-config.sections = grants
\
                     machine-config.sections = spaces
"
                ),
                3,
                ErrorKind::Repeated,
            ),
        ];
        for (text, line, kind) in cases
        {
            assert_eq!(refusal(&text), (line, kind), "{text:?}");
        }
    }

    // Defect caught: a boot profile an interface may also open, which would
    // run a second session of it that no restart limit counts.
    #[test]
    fn a_boot_profile_bound_to_an_interface_is_refused()
    {
        let policy = decode(b"interface.console = console test\n").unwrap();
        let boot =
            profile::decode(b"test", b"leader = app test.seraph.a main\nstart = boot\n").unwrap();
        let open = profile::decode(b"console", b"leader = app test.seraph.a main\n").unwrap();
        let unbound = profile::decode(
            b"server",
            b"leader = app test.seraph.a main\npreset = server\nstart = boot\n",
        )
        .unwrap();
        assert_eq!(
            check_profile(&boot, &policy),
            Err(Conflict::BootProfileBound)
        );
        assert_eq!(check_profile(&open, &policy), Ok(()));
        assert_eq!(check_profile(&unbound, &policy), Ok(()));
    }

    // Defect caught: an interface given another interface's recovery
    // console, a recovery console read from a malformed line, or the lines of
    // the prefix taken out of order.
    #[test]
    fn an_interface_recovers_with_the_profile_its_line_names()
    {
        let policy = decode(
            b"interface.console = console\nrecovery.console = recovery\nrecovery.rshd = rescue\n",
        )
        .unwrap();
        assert_eq!(policy.recovery("console"), Some("recovery"));
        assert_eq!(policy.recovery("rshd"), Some("rescue"));
        assert_eq!(policy.recovery("seat0"), None);
        assert!(policy.recovers_any("rescue"));
        assert!(!policy.recovers_any("console"));
        assert!(!policy.binds("console", "recovery"));
        assert_eq!(decode(b"").unwrap().recovery("console"), None);
        assert_eq!(
            refusal("recovery.console = a b\n"),
            (1, ErrorKind::Value("recovery"))
        );
        assert_eq!(
            refusal("recovery.console = \n"),
            (1, ErrorKind::Value("recovery"))
        );
        assert_eq!(refusal("recovery.Console = a\n"), (1, ErrorKind::KeyName));
        assert_eq!(
            refusal("recovery.b = a\nrecovery.a = a\n"),
            (2, ErrorKind::Order)
        );
        assert_eq!(
            refusal("recovery.a = a\nrecovery.a = b\n"),
            (2, ErrorKind::Order)
        );
    }

    // Defect caught: a recovery console that would wait for the owner storage
    // it stands in for, or one started at boot, which no interface's open
    // would then reach.
    #[test]
    fn a_recovery_console_with_owner_storage_or_a_boot_start_is_refused()
    {
        let policy = decode(b"recovery.console = recovery\n").unwrap();
        let of = |text: &'static [u8]| profile::decode(b"recovery", text).unwrap();
        assert_eq!(
            check_profile(
                &of(b"leader = app test.seraph.a main\npersist = none\n"),
                &policy
            ),
            Ok(())
        );
        assert_eq!(
            check_profile(&of(b"leader = app test.seraph.a main\n"), &policy),
            Err(Conflict::RecoveryUsesOwnerStorage)
        );
        assert_eq!(
            check_profile(
                &of(b"leader = app test.seraph.a main\npersist = none\nstart = boot\n"),
                &policy
            ),
            Err(Conflict::BootProfileBound)
        );
        let other = profile::decode(b"console", b"leader = app test.seraph.a main\n").unwrap();
        assert_eq!(check_profile(&other, &policy), Ok(()));
    }
}

#[cfg(kani)]
mod proofs
{
    //! The decoder of image policy proved in the induction form
    //! (docs/testing.md § Bounded verification, Parser proofs): one line's
    //! reading on every key form and a covering set of values, and its step
    //! from any state. [`decode`]'s loop over the lines (`svc_grammar::entries`,
    //! proved in its crate), its alphabet read and the accessors' walks of the
    //! validated text are the drivers the replay test and the fuzz target
    //! check through `property::policy_holds`. The value readers are proved
    //! in `crate::value`.

    use svc_grammar::Entry;

    use super::Seen;
    use crate::property;

    // The key forms with each outcome of their values, dealt over four
    // harnesses by key so each keeps within its budget: each prefix's name in
    // and out of the form, and none; each value in and out of its key's form
    // (a list in order, out of order, repeated; a rank at and past
    // `u32::MAX`; a time of each unit); the clamp's key with a byte more; a
    // prefix without its dot; a key of no form. The value readers are proved
    // on every short value in `crate::value`; these prove the line's reading
    // around them. Each line is its own call on constant text, so the solver
    // reads its lengths and bytes as constants; the bound covers the longest
    // key, 29 bytes.

    /// The interface and rank keys.
    #[kani::proof]
    #[kani::unwind(31)]
    fn policy_line_holds_on_interface_and_rank()
    {
        property::policy_line_holds("interface.a", "a b");
        property::policy_line_holds("interface.a", "b a");
        property::policy_line_holds("interface.a", "a a");
        property::policy_line_holds("interface.a", "A");
        property::policy_line_holds("interface.a", "");
        property::policy_line_holds("interface.b", "a");
        property::policy_line_holds("interface.A", "a");
        property::policy_line_holds("interface.", "a");
        property::policy_line_holds("rank.a", "0");
        property::policy_line_holds("rank.a", "4294967295");
        property::policy_line_holds("rank.a", "4294967296");
        property::policy_line_holds("rank.a", "x");
        property::policy_line_holds("rank.b", "1");
        property::policy_line_holds("rank.-", "1");
        property::policy_line_holds("rank.", "1");
    }

    /// The clients and recovery keys.
    #[kani::proof]
    #[kani::unwind(31)]
    fn policy_line_holds_on_clients_and_recovery()
    {
        property::policy_line_holds("clients.a", "b c");
        property::policy_line_holds("clients.a", "a");
        property::policy_line_holds("clients.a", "c b");
        property::policy_line_holds("clients.a", "B");
        property::policy_line_holds("clients.A", "b");
        property::policy_line_holds("clients.", "b");
        property::policy_line_holds("recovery.a", "b");
        property::policy_line_holds("recovery.a", "b c");
        property::policy_line_holds("recovery.a", "B");
        property::policy_line_holds("recovery.a", "");
        property::policy_line_holds("recovery.A", "b");
        property::policy_line_holds("recovery.", "b");
    }

    /// The clamp, the admission, the counts and the keys of no form.
    #[kani::proof]
    #[kani::unwind(31)]
    fn policy_line_holds_on_the_clamp_and_admission()
    {
        property::policy_line_holds("shutdown_grace_max", "1s");
        property::policy_line_holds("shutdown_grace_max", "10ms");
        property::policy_line_holds("shutdown_grace_max", "x");
        property::policy_line_holds("shutdown_grace_maxx", "1s");
        property::policy_line_holds("interface", "a");
        property::policy_line_holds("x", "a");
        property::policy_line_holds("machine-config", "admit");
        property::policy_line_holds("machine-config", "admitx");
        property::policy_line_holds("machine-config", "local");
        property::policy_line_holds("machine-config", "admit local");
        property::policy_line_holds("machine-config", "admit local local");
        property::policy_line_holds("machine-config", "admit locals");
        property::policy_line_holds("machine-config", "admit LOCAL");
        property::policy_line_holds("machine-config.trust", "16");
        property::policy_line_holds("machine-config.trust", "17");
        property::policy_line_holds("owner-trust.trust", "0");
        property::policy_line_holds("owner-trust.trust", "x");
    }

    /// The ceiling's two lists, and the profile fields the ceiling never
    /// names.
    #[kani::proof]
    #[kani::unwind(31)]
    fn policy_line_holds_on_the_ceiling_lists()
    {
        property::policy_line_holds("machine-config.sections", "grants spaces");
        property::policy_line_holds("machine-config.sections", "spaces grants");
        property::policy_line_holds("machine-config.sections", "trust");
        property::policy_line_holds("machine-config.sections", "");
        property::policy_line_holds("machine-config.profile-fields", "leader sets");
        property::policy_line_holds("machine-config.profile-fields", "sets leader");
        property::policy_line_holds("machine-config.profile-fields", "seeds");
        property::policy_line_holds("machine-config.profile-fields", "owner");
        property::policy_line_holds("machine-config.profile-fieldsx", "sets");
    }

    /// Two valid pins, the first below the second, as text.
    macro_rules! pin_a {
        () => {
            concat!(
                "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
                "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"
            )
        };
    }
    macro_rules! pin_b {
        () => {
            concat!(
                "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1",
                "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"
            )
        };
    }

    /// The `machine-config` line of `value` against the property's reading.
    /// The key-form harnesses' bound does not reach a pin's 128 digits, so
    /// each pin form is a harness of its own below, bounded by its value's
    /// length: one pin's value is 134 bytes or fewer, two pins' 263. The pins
    /// are constant text, so the solver reads them as constants.
    fn pin_line(value: &str)
    {
        property::policy_line_holds("machine-config", value);
    }

    /// One pin.
    #[kani::proof]
    #[kani::unwind(136)]
    fn policy_line_holds_on_one_pin()
    {
        pin_line(concat!("admit ", pin_a!()));
    }

    /// The local root and one pin; a pin then `local`, refused as the
    /// key's value. Each value is 140 bytes or fewer.
    #[kani::proof]
    #[kani::unwind(142)]
    fn policy_line_holds_on_the_local_root_and_one_pin()
    {
        pin_line(concat!("admit local ", pin_a!()));
        pin_line(concat!("admit ", pin_a!(), " local"));
    }

    /// Two pins in ascending order.
    #[kani::proof]
    #[kani::unwind(265)]
    fn policy_line_holds_on_two_ascending_pins()
    {
        pin_line(concat!("admit ", pin_a!(), " ", pin_b!()));
    }

    /// Two pins in descending order, refused as the order fault.
    #[kani::proof]
    #[kani::unwind(265)]
    fn policy_line_holds_on_two_descending_pins()
    {
        pin_line(concat!("admit ", pin_b!(), " ", pin_a!()));
    }

    /// Two equal pins, refused as the order fault.
    #[kani::proof]
    #[kani::unwind(265)]
    fn policy_line_holds_on_two_equal_pins()
    {
        pin_line(concat!("admit ", pin_a!(), " ", pin_a!()));
    }

    /// A pin a digit short.
    #[kani::proof]
    #[kani::unwind(136)]
    fn policy_line_holds_on_a_short_pin()
    {
        pin_line(concat!(
            "admit ",
            "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
            "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0"
        ));
    }

    /// A pin with an uppercase digit.
    #[kani::proof]
    #[kani::unwind(136)]
    fn policy_line_holds_on_an_uppercase_pin()
    {
        pin_line(concat!(
            "admit ",
            "B1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1",
            "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"
        ));
    }

    /// Any state: the last interface and rank names `a`, `b` or none, the
    /// last clients profile and the last recovery id likewise, the clamp,
    /// the admission and the counts set or not, and the ceiling's lists
    /// from `ceiling`.
    fn any_seen(ceiling: (Option<&'static str>, Option<&'static str>)) -> Seen<'static>
    {
        let last = || match kani::any::<u8>()
        {
            0 => Some("a"),
            1 => Some("b"),
            _ => None,
        };
        Seen {
            interface: last(),
            rank: last(),
            clients: last(),
            recovery: last(),
            shutdown_grace_max_ms: kani::any(),
            machine_config: if kani::any() { Some("admit") } else { None },
            machine_trust: kani::any(),
            owner_trust: kani::any(),
            machine_sections: ceiling.0,
            machine_profile_fields: ceiling.1,
        }
    }

    /// The step of one line of image policy from any state ([`any_seen`]),
    /// with the ceiling's two lists both set or both not, since no line of
    /// the three harnesses below reads them and the step must keep them.
    /// The lines are those of the key-form harnesses but the ceiling's, which
    /// [`ceiling_step_holds_from_any_state`] takes, dealt over three harnesses
    /// by key so each keeps within its budget; the bound is the key-form
    /// harnesses'.
    fn steps_from_any_state() -> impl Fn(&'static str, &'static str)
    {
        let ceiling = if kani::any()
        {
            (Some("grants"), Some("sets"))
        }
        else
        {
            (None, None)
        };
        let seen = any_seen(ceiling);
        let line = kani::any();
        move |key, value| property::policy_step_holds(&seen, Entry { line, key, value })
    }

    /// The interface and rank lines from any state ([`steps_from_any_state`]).
    #[kani::proof]
    #[kani::unwind(31)]
    fn policy_step_holds_on_interface_and_rank()
    {
        let step = steps_from_any_state();
        step("interface.a", "a b");
        step("interface.a", "b a");
        step("interface.a", "a a");
        step("interface.a", "A");
        step("interface.a", "");
        step("interface.b", "a");
        step("interface.A", "a");
        step("interface.", "a");
        step("rank.a", "0");
        step("rank.a", "4294967295");
        step("rank.a", "4294967296");
        step("rank.a", "x");
        step("rank.b", "1");
        step("rank.-", "1");
        step("rank.", "1");
    }

    /// The clients and recovery lines from any state ([`steps_from_any_state`]).
    #[kani::proof]
    #[kani::unwind(31)]
    fn policy_step_holds_on_clients_and_recovery()
    {
        let step = steps_from_any_state();
        step("clients.a", "b c");
        step("clients.a", "a");
        step("clients.a", "c b");
        step("clients.b", "a");
        step("clients.A", "b");
        step("recovery.a", "b");
        step("recovery.a", "b c");
        step("recovery.b", "a");
        step("recovery.A", "b");
    }

    /// The clamp, the admission, the counts and the keys of no form from any
    /// state ([`steps_from_any_state`]).
    #[kani::proof]
    #[kani::unwind(31)]
    fn policy_step_holds_on_the_clamp_and_admission()
    {
        let step = steps_from_any_state();
        step("shutdown_grace_max", "1s");
        step("shutdown_grace_max", "10ms");
        step("shutdown_grace_max", "x");
        step("shutdown_grace_maxx", "1s");
        step("interface", "a");
        step("x", "a");
        step("machine-config", "admit");
        step("machine-config", "local");
        step("machine-config.trust", "16");
        step("machine-config.trust", "17");
        step("owner-trust.trust", "0");
        step("owner-trust.trust", "x");
    }

    /// A line of image policy's ceiling from any state ([`any_seen`]), each
    /// list set or not: a list in and out of its form, and the profile
    /// field the ceiling never names. Apart from
    /// [`policy_step_holds_on_interface_and_rank`], so each harness keeps within
    /// its budget. The bound is the key-form harnesses'.
    #[kani::proof]
    #[kani::unwind(31)]
    fn ceiling_step_holds_from_any_state()
    {
        let sections = if kani::any() { Some("grants") } else { None };
        let fields = if kani::any() { Some("sets") } else { None };
        let seen = any_seen((sections, fields));
        let line = kani::any();
        let step = |key, value| property::policy_step_holds(&seen, Entry { line, key, value });
        step("machine-config.sections", "spaces");
        step("machine-config.sections", "x");
        step("machine-config.profile-fields", "leader");
        step("machine-config.profile-fields", "seeds");
    }
}
