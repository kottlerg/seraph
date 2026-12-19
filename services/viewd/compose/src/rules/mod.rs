// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/rules/mod.rs

//! The session's rules over a launched entry's asks
//! (docs/application-model.md § Asks and declarations, § Grants): which asks
//! a launch grants within its job's ceiling, which it refers to the leader,
//! and which it withholds.
//!
//! An identity's [`Rules`] are the defaults, or, when a grant names its
//! identity and entry, the grant: the asks the grant names are granted, with
//! each ask one of them covers (`covers`), and every other ask the defaults
//! leave to consent is withheld, since the grant is the identity's ceiling. A
//! launch applies the stricter of the child's rules and those of every
//! identity on its job's creation path ([`Rules::stricter`]): each launch view
//! keeps the fold of its path, so a rule a job's own app holds is never
//! relaxed by a child it starts.
//!
//! A session's grants are its image grants, [`SessionGrants`], taken only
//! from a body whose digest is the one sessiond accepted, and the machine
//! grants of its profile in the provisioning statement, [`MachineGrants`],
//! taken only beside the grants ceiling at the digest sessiond accepted. An
//! entry's grant is the union of its image line, under the pin that verified
//! the image grants, and its machine line within the ceiling's line for its
//! root's scope ([`SessionRules`]), each side of that intersection read with
//! the asks it covers: a machine ask is admitted when the ceiling's line names
//! it or an ask covering it, and a ceiling ask when the machine line names an
//! ask covering it. A machine grant names an app by identifier, so it reaches
//! an app of a system or a machine root only where the image designer's
//! ceiling admits that identifier in that root's scope, and never an owner's
//! root. Nothing here makes a syscall.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use app_manifest::Ask;
use app_manifest::forms::NAMED_ASKS;
use objsig::enrol::Pin;
use sessiond_config::grants::{self, Scope};

use crate::{RootScope, Roots};

/// How a session decides an ask, the strictest last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rule
{
    /// Granted within the job's ceiling, and referred to the leader beyond
    /// it.
    Granted,
    /// Referred to the leader, within the job's ceiling or not.
    OnConsent,
    /// Neither granted nor referred: the ask is taken as not made.
    Withheld,
}

/// The asks named by one word, in the order of their rules in [`Rules`].
const NAMED: usize = 9;

/// The index of a one-word ask's rule in [`Rules`]; `None` for an ask with
/// a name ([`Param`]).
const fn named_index(ask: &Ask<'_>) -> Option<usize>
{
    match ask
    {
        Ask::Designated => Some(0),
        Ask::Files => Some(1),
        Ask::Namespace => Some(2),
        Ask::NamespaceRead => Some(3),
        Ask::Home => Some(4),
        Ask::Commands => Some(5),
        Ask::Temp => Some(6),
        Ask::Runtime => Some(7),
        Ask::Pty => Some(8),
        Ask::Volume(_) | Ask::Space(_) | Ask::Capability(_) => None,
    }
}

/// The default rule of each one-word ask, by [`named_index`], as a console
/// and a desktop profile alike apply it: what reaches only the session's
/// scratch, its rendezvous tree, its command index, a PTY or a designated
/// item is granted, and what reaches the owner's data waits for consent.
const DEFAULTS: [Rule; NAMED] = [
    Rule::Granted,   // designated
    Rule::OnConsent, // files
    Rule::OnConsent, // namespace
    Rule::OnConsent, // namespace:read
    Rule::OnConsent, // home
    Rule::Granted,   // commands
    Rule::Granted,   // temp
    Rule::Granted,   // runtime
    Rule::Granted,   // pty
];

/// Whether a grant of `wider` covers the ask `narrower`, a different one:
/// `wider` holds every part of the namespace `narrower` names, at
/// `narrower`'s access or wider, so granting `narrower` too grants nothing
/// `wider` does not (`crate::launch`). `namespace` covers each ask for a
/// part of the namespace: `namespace:read`, `files`, `home`, `commands`,
/// `temp`, `runtime`, every `volume:<name>` and every `space:<name>`,
/// whatever its name. No other
/// ask covers another: `namespace:read` holds each part read-only, and every
/// other ask for a part, a single entry.
const fn covers(wider: &Ask<'_>, narrower: &Ask<'_>) -> bool
{
    matches!(wider, Ask::Namespace)
        && matches!(
            narrower,
            Ask::NamespaceRead
                | Ask::Files
                | Ask::Home
                | Ask::Commands
                | Ask::Temp
                | Ask::Runtime
                | Ask::Volume(_)
                | Ask::Space(_)
        )
}

/// An ask with a name: a volume, a space or a named capability.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Param
{
    /// `volume:<name>`.
    Volume(Vec<u8>),
    /// `space:<name>`.
    Space(Vec<u8>),
    /// `<service>.<name>`.
    Capability(Vec<u8>),
}

impl Param
{
    /// The ask `ask` as a [`Param`]; `None` for a one-word ask.
    fn of(ask: &Ask<'_>) -> Option<Self>
    {
        match *ask
        {
            Ask::Volume(name) => Some(Self::Volume(name.to_vec())),
            Ask::Space(name) => Some(Self::Space(name.to_vec())),
            Ask::Capability(name) => Some(Self::Capability(name.to_vec())),
            Ask::Designated
            | Ask::Files
            | Ask::Namespace
            | Ask::NamespaceRead
            | Ask::Home
            | Ask::Commands
            | Ask::Temp
            | Ask::Runtime
            | Ask::Pty => None,
        }
    }

    /// Whether the param is the ask `ask`.
    fn is(&self, ask: &Ask<'_>) -> bool
    {
        match (self, *ask)
        {
            (Self::Volume(held), Ask::Volume(name))
            | (Self::Space(held), Ask::Space(name))
            | (Self::Capability(held), Ask::Capability(name)) => held.as_slice() == name,
            (Self::Volume(_) | Self::Space(_) | Self::Capability(_), _) => false,
        }
    }
}

/// The rule of each ask for one identity, or folded over a job's creation
/// path: one rule per one-word ask, a rule for every volume, one for every
/// space, one for every named capability, and the asks with a name whose
/// rule differs from the one for their kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules
{
    named: [Rule; NAMED],
    /// The rule of a volume that [`Self::exceptions`] does not list.
    volumes: Rule,
    /// The rule of a space that [`Self::exceptions`] does not list.
    spaces: Rule,
    /// The rule of a named capability that [`Self::exceptions`] does not
    /// list.
    otherwise: Rule,
    /// Asks with a name, each with its rule, none at the rule for its kind
    /// ([`Self::base`]).
    exceptions: Vec<(Param, Rule)>,
}

impl Rules
{
    /// The defaults: an identity no grant names. A volume, a space and a
    /// named capability each wait for consent.
    #[must_use]
    pub const fn defaults() -> Self
    {
        Self {
            named: DEFAULTS,
            volumes: Rule::OnConsent,
            spaces: Rule::OnConsent,
            otherwise: Rule::OnConsent,
            exceptions: Vec::new(),
        }
    }

    /// The rules of an identity whose grant names `asks`: each granted, with
    /// every ask one of them covers (`covers`), the asks the defaults grant
    /// granted, and every other ask withheld.
    #[must_use]
    pub fn granting<'a>(asks: impl IntoIterator<Item = Ask<'a>>) -> Self
    {
        let mut rules = Self {
            named: DEFAULTS.map(|rule| match rule
            {
                Rule::Granted => Rule::Granted,
                Rule::OnConsent | Rule::Withheld => Rule::Withheld,
            }),
            volumes: Rule::Withheld,
            spaces: Rule::Withheld,
            otherwise: Rule::Withheld,
            exceptions: Vec::new(),
        };
        for ask in asks
        {
            if let Some(slot) = named_index(&ask).and_then(|index| rules.named.get_mut(index))
            {
                *slot = Rule::Granted;
            }
            else if let Some(param) = Param::of(&ask)
                && !rules.exceptions.iter().any(|(held, _)| *held == param)
            {
                rules.exceptions.push((param, Rule::Granted));
            }
            for (_, covered) in NAMED_ASKS
            {
                if covers(&ask, &covered)
                    && let Some(slot) =
                        named_index(&covered).and_then(|index| rules.named.get_mut(index))
                {
                    *slot = Rule::Granted;
                }
            }
            // A volume's or a space's name does not enter whether an ask
            // covers it.
            if covers(&ask, &Ask::Volume(&[]))
            {
                rules.volumes = Rule::Granted;
            }
            if covers(&ask, &Ask::Space(&[]))
            {
                rules.spaces = Rule::Granted;
            }
        }
        let bases = (rules.volumes, rules.spaces, rules.otherwise);
        rules
            .exceptions
            .retain(|(param, rule)| *rule != base_of(param, bases));
        rules
    }

    /// The rule of `ask`.
    #[must_use]
    pub fn rule(&self, ask: &Ask<'_>) -> Rule
    {
        if let Some(index) = named_index(ask)
        {
            return self.named.get(index).copied().unwrap_or(Rule::Withheld);
        }
        let base = match ask
        {
            Ask::Volume(_) => self.volumes,
            Ask::Space(_) => self.spaces,
            Ask::Capability(_)
            | Ask::Designated
            | Ask::Files
            | Ask::Namespace
            | Ask::NamespaceRead
            | Ask::Home
            | Ask::Commands
            | Ask::Temp
            | Ask::Runtime
            | Ask::Pty => self.otherwise,
        };
        self.exceptions
            .iter()
            .find(|(param, _)| param.is(ask))
            .map_or(base, |&(_, rule)| rule)
    }

    /// The stricter of `self` and `other` for every ask: the rules of a
    /// child launched from a view whose creation path folds to `other`.
    #[must_use]
    pub fn stricter(&self, other: &Self) -> Self
    {
        let mut named = self.named;
        for (rule, theirs) in named.iter_mut().zip(other.named)
        {
            *rule = (*rule).max(theirs);
        }
        let volumes = self.volumes.max(other.volumes);
        let spaces = self.spaces.max(other.spaces);
        let otherwise = self.otherwise.max(other.otherwise);
        let mut exceptions: Vec<(Param, Rule)> = Vec::new();
        for (param, _) in self.exceptions.iter().chain(&other.exceptions)
        {
            if exceptions.iter().any(|(held, _)| held == param)
            {
                continue;
            }
            let rule = self.param_rule(param).max(other.param_rule(param));
            if rule != base_of(param, (volumes, spaces, otherwise))
            {
                exceptions.push((param.clone(), rule));
            }
        }
        Self {
            named,
            volumes,
            spaces,
            otherwise,
            exceptions,
        }
    }

    /// The rule of the ask with a name `param`.
    fn param_rule(&self, param: &Param) -> Rule
    {
        self.exceptions
            .iter()
            .find(|(held, _)| held == param)
            .map_or_else(|| self.base(param), |&(_, rule)| rule)
    }

    /// The rule of an ask with a name of `param`'s kind that
    /// [`Self::exceptions`] does not list.
    fn base(&self, param: &Param) -> Rule
    {
        base_of(param, (self.volumes, self.spaces, self.otherwise))
    }

    /// The asks of `asks` these rules withhold, in order: what a launch
    /// logs as asked beyond the grant.
    pub fn withheld<'s, 'a>(&'s self, asks: &'s [Ask<'a>]) -> impl Iterator<Item = &'s Ask<'a>>
    {
        asks.iter()
            .filter(move |ask| self.rule(ask) == Rule::Withheld)
    }
}

/// The rule for `param`'s kind, of the rules (`volumes`, `spaces`,
/// `otherwise`): `volumes` for a volume, `spaces` for a space and
/// `otherwise` for a named capability.
const fn base_of(param: &Param, (volumes, spaces, otherwise): (Rule, Rule, Rule)) -> Rule
{
    match param
    {
        Param::Volume(_) => volumes,
        Param::Space(_) => spaces,
        Param::Capability(_) => otherwise,
    }
}

impl Default for Rules
{
    fn default() -> Self
    {
        Self::defaults()
    }
}

/// An ask as a manifest's `asks` writes it, for a log line.
pub struct AskText<'s, 'a>(pub &'s Ask<'a>);

impl fmt::Display for AskText<'_, '_>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        fn text(name: &[u8]) -> &str
        {
            core::str::from_utf8(name).unwrap_or("?")
        }
        match *self.0
        {
            Ask::Designated => f.write_str("designated"),
            Ask::Files => f.write_str("files"),
            Ask::Namespace => f.write_str("namespace"),
            Ask::NamespaceRead => f.write_str("namespace:read"),
            Ask::Home => f.write_str("home"),
            Ask::Commands => f.write_str("commands"),
            Ask::Temp => f.write_str("temp"),
            Ask::Runtime => f.write_str("runtime"),
            Ask::Pty => f.write_str("pty"),
            Ask::Volume(name) => write!(f, "volume:{}", text(name)),
            Ask::Space(name) => write!(f, "space:{}", text(name)),
            Ask::Capability(name) => f.write_str(text(name)),
        }
    }
}

/// The install path of the grants file of the profile `profile`
/// (`sessiond_config::GRANTS_DIR`); `None` for a name that is not a label
/// of 1 or more bytes of `a` to `z`, `0` to `9`, `.`, `_`, `+` and `-`,
/// which no profile sessiond takes has.
#[must_use]
pub fn grants_path(profile: &[u8]) -> Option<String>
{
    grants_file(sessiond_config::GRANTS_DIR, profile)
}

/// The name, in the machine's provisioning statement, of the machine grants
/// of the profile `profile` (`sessiond_config::STATEMENT_GRANTS_DIR`), which
/// the view service reads through the statement's handle; `None` as
/// [`grants_path`].
#[must_use]
pub fn machine_grants_member(profile: &[u8]) -> Option<String>
{
    grants_file(sessiond_config::STATEMENT_GRANTS_DIR, profile)
}

/// `<dir>/<profile>.grants`, for a profile name that is a label; `None`
/// otherwise.
fn grants_file(dir: &str, profile: &[u8]) -> Option<String>
{
    let label = |b: &u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'+' | b'-');
    let name = core::str::from_utf8(profile)
        .ok()
        .filter(|name| !name.is_empty() && name.as_bytes().iter().all(label))?;
    let suffix = sessiond_config::GRANTS_SUFFIX;
    let mut path = String::new();
    let len = dir
        .len()
        .saturating_add(1)
        .saturating_add(name.len())
        .saturating_add(suffix.len());
    path.try_reserve_exact(len).ok()?;
    path.push_str(dir);
    path.push('/');
    path.push_str(name);
    path.push_str(suffix);
    Some(path)
}

/// The install path of image policy's grants ceiling
/// (`sessiond_config::MACHINE_GRANTS_PATH`), under which a session's machine
/// grants are taken ([`MachineGrants`]).
pub const CEILING_PATH: &str = sessiond_config::MACHINE_GRANTS_PATH;

/// The SHA-512 of a body, as the grants file's index line and procmgr's
/// verified read state it.
pub type Digest = [u8; 64];

/// Why a session's image grants, or its machine grants, were not taken: its
/// launches apply the rest of its grants, or the defaults alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotTaken
{
    /// The body read is not the one sessiond accepted: the image grants'
    /// under the grants directory's index, or the grants ceiling's.
    Digest,
    /// The grants do not decode (`sessiond_config::Error`).
    Decode(sessiond_config::Error),
    /// The grants ceiling does not decode (`sessiond_config::Error`).
    Ceiling(sessiond_config::Error),
}

/// A session's image grants: the text of its profile's grants file, which
/// decoded, and the pin of the root that verified it, the only root whose
/// apps it grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionGrants
{
    profile: Vec<u8>,
    text: Vec<u8>,
    pin: Pin,
}

impl SessionGrants
{
    /// Take the grants file of the profile `profile` whose body `body`
    /// procmgr's verified read returned, its SHA-512 `read` and the pin
    /// `pin` of the root that verified it, when `read` is `accepted`, the
    /// digest sessiond accepted.
    ///
    /// # Errors
    ///
    /// [`NotTaken::Digest`] when the digests differ;
    /// [`NotTaken::Decode`] for a body `sessiond_config::grants::decode`
    /// refuses.
    pub fn take(
        profile: &[u8],
        body: &[u8],
        (read, accepted): (&Digest, &Digest),
        pin: &Pin,
    ) -> Result<Self, NotTaken>
    {
        if read != accepted
        {
            return Err(NotTaken::Digest);
        }
        grants::decode(profile, body).map_err(NotTaken::Decode)?;
        Ok(Self {
            profile: profile.to_vec(),
            text: body.to_vec(),
            pin: *pin,
        })
    }

    /// The line of the entry `entry` of the app `identifier` under the root
    /// `pin`, when one names it and `pin` is the one that verified the
    /// grants.
    fn line(&self, pin: &Pin, identifier: &str, entry: &str) -> Option<grants::Grant<'_>>
    {
        if *pin != self.pin
        {
            return None;
        }
        // The text decoded when it was taken, and nothing changes it since.
        grants::decode(&self.profile, &self.text)
            .ok()?
            .for_entry(identifier, entry)
    }
}

/// A session's machine grants: the text of its profile's grants in the
/// machine's provisioning statement, which decoded, and the text of image
/// policy's grants ceiling, taken at the digest sessiond accepted. A machine
/// line names an app by identifier: it reaches the app of a root the session's
/// tree gives the system or the machine scope only within the ceiling's line
/// for that scope ([`Scope`]), and never an owner's root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachineGrants
{
    profile: Vec<u8>,
    text: Vec<u8>,
    ceiling: Vec<u8>,
}

impl MachineGrants
{
    /// Take the statement's grants of the profile `profile`, whose body
    /// `body` procmgr's `READ_MEMBER` returned at the statement index's
    /// line, under the grants ceiling `ceiling`, whose body procmgr's
    /// verified read returned with its SHA-512 `read`, when `read` is
    /// `accepted`, the digest sessiond accepted.
    ///
    /// # Errors
    ///
    /// [`NotTaken::Digest`] when the ceiling's digests differ;
    /// [`NotTaken::Ceiling`] for a ceiling
    /// `sessiond_config::grants::decode_ceiling` refuses;
    /// [`NotTaken::Decode`] for grants `sessiond_config::grants::decode`
    /// refuses.
    pub fn take(
        profile: &[u8],
        body: &[u8],
        ceiling: &[u8],
        (read, accepted): (&Digest, &Digest),
    ) -> Result<Self, NotTaken>
    {
        if read != accepted
        {
            return Err(NotTaken::Digest);
        }
        grants::decode_ceiling(ceiling).map_err(NotTaken::Ceiling)?;
        grants::decode(profile, body).map_err(NotTaken::Decode)?;
        Ok(Self {
            profile: profile.to_vec(),
            text: body.to_vec(),
            ceiling: ceiling.to_vec(),
        })
    }

    /// The machine line of the entry `entry` of the app `identifier` and the
    /// ceiling's line of `scope` for it, each when one names it.
    fn lines(
        &self,
        scope: Scope,
        identifier: &str,
        entry: &str,
    ) -> (Option<grants::Grant<'_>>, Option<grants::Grant<'_>>)
    {
        // Both texts decoded when they were taken, and nothing changes them
        // since.
        let line = grants::decode(&self.profile, &self.text)
            .ok()
            .and_then(|grants| grants.for_entry(identifier, entry));
        let bound = grants::decode_ceiling(&self.ceiling)
            .ok()
            .and_then(|ceiling| ceiling.bound(scope, identifier, entry));
        (line, bound)
    }

    /// The asks the machine line of the entry `entry` of the app
    /// `identifier` and the ceiling's line of `scope` for it both hold: each
    /// ask of the machine line the ceiling's line names or covers
    /// (`covers`), then each ask of the ceiling's line the machine line covers
    /// and does not name. `None` when either line is absent, so the machine
    /// grant does not apply.
    fn admitted<'s>(
        &'s self,
        scope: Scope,
        identifier: &str,
        entry: &str,
    ) -> Option<impl Iterator<Item = Ask<'s>> + use<'s>>
    {
        let (Some(line), Some(bound)) = self.lines(scope, identifier, entry)
        else
        {
            return None;
        };
        Some(
            line.asks()
                .filter(move |ask| bounds(&bound, ask))
                .chain(bound.asks().filter(move |held| {
                    line.asks().all(|ask| ask != *held) && line.asks().any(|ask| covers(&ask, held))
                })),
        )
    }

    /// The asks of the machine line of the entry `entry` of the app
    /// `identifier` that the ceiling's line of `scope` for it neither names
    /// nor covers, in order: every ask of the line when the ceiling has none
    /// for it.
    fn beyond<'s>(
        &'s self,
        scope: Scope,
        identifier: &str,
        entry: &str,
    ) -> impl Iterator<Item = Ask<'s>> + use<'s>
    {
        let (line, bound) = self.lines(scope, identifier, entry);
        line.into_iter()
            .flat_map(|line| line.asks())
            .filter(move |ask| !bound.is_some_and(|bound| bounds(&bound, ask)))
    }

    /// The identifier and entry of each machine line the ceiling bounds in
    /// neither scope, in order: lines that give no app an ask, which the view
    /// service logs when it takes the grants.
    pub fn unbounded(&self) -> impl Iterator<Item = (&str, &str)>
    {
        let ceiling = grants::decode_ceiling(&self.ceiling).ok();
        grants::decode(&self.profile, &self.text)
            .ok()
            .into_iter()
            .flat_map(|grants| grants.lines())
            .filter(move |line| {
                [Scope::System, Scope::Machine].iter().all(|&scope| {
                    ceiling.as_ref().is_none_or(|ceiling| {
                        ceiling.bound(scope, line.identifier, line.entry).is_none()
                    })
                })
            })
            .map(|line| (line.identifier, line.entry))
    }
}

/// Whether the ceiling's line `bound` names the ask `ask` or an ask that
/// covers it (`covers`).
fn bounds(bound: &grants::Grant<'_>, ask: &Ask<'_>) -> bool
{
    bound.asks().any(|held| held == *ask || covers(&held, ask))
}

/// What rules a session's launches: its image grants and its machine grants,
/// each when it took them, and the scope its tree gives each root whose
/// apps its view composed.
#[derive(Clone, Debug, Default)]
pub struct SessionRules
{
    /// The session's image grants.
    pub image: Option<SessionGrants>,
    /// The session's machine grants.
    pub machine: Option<MachineGrants>,
    /// The roots the composition asked about, with their scopes.
    pub roots: Roots,
}

impl SessionRules
{
    /// The scope of the ceiling's lines that bound a machine grant to an app
    /// of the root `pin`: `None` for an owner's root or a root the view did
    /// not compose, which no machine grant reaches.
    fn bound_scope(&self, pin: &Pin) -> Option<Scope>
    {
        match self.roots.scope(pin)?
        {
            RootScope::System => Some(Scope::System),
            RootScope::Machine => Some(Scope::Machine),
            RootScope::Owner => None,
        }
    }

    /// The rules of the entry `entry` of the app `identifier` under the root
    /// `pin`: when its image line, under the pin that verified the image
    /// grants, or its machine line within the ceiling's line for the root's
    /// scope applies, the grant of the union of their asks; the defaults
    /// otherwise.
    #[must_use]
    pub fn rules(&self, pin: &Pin, identifier: &[u8], entry: &[u8]) -> Rules
    {
        let (Ok(identifier), Ok(entry)) = (
            core::str::from_utf8(identifier),
            core::str::from_utf8(entry),
        )
        else
        {
            return Rules::defaults();
        };
        let image = self
            .image
            .as_ref()
            .and_then(|grants| grants.line(pin, identifier, entry));
        let machine = self.machine.as_ref().and_then(|grants| {
            self.bound_scope(pin)
                .and_then(|scope| grants.admitted(scope, identifier, entry))
        });
        if image.is_none() && machine.is_none()
        {
            return Rules::defaults();
        }
        Rules::granting(
            image
                .into_iter()
                .flat_map(|line| line.asks())
                .chain(machine.into_iter().flatten()),
        )
    }

    /// The asks of the machine line of the entry `entry` of the app
    /// `identifier` under the root `pin` beyond the ceiling's line for the
    /// root's scope, in order: what a launch logs as asked beyond the
    /// ceiling. None for an owner's root, which no machine grant reaches.
    pub fn beyond_ceiling<'s>(
        &'s self,
        pin: &Pin,
        identifier: &[u8],
        entry: &[u8],
    ) -> impl Iterator<Item = Ask<'s>> + use<'s>
    {
        let beyond = (|| {
            let identifier = core::str::from_utf8(identifier).ok()?;
            let entry = core::str::from_utf8(entry).ok()?;
            let scope = self.bound_scope(pin)?;
            Some(self.machine.as_ref()?.beyond(scope, identifier, entry))
        })();
        beyond.into_iter().flatten()
    }
}

#[cfg(test)]
mod tests;
