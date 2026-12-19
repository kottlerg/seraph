// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/rules/mod.rs

//! The session's rules over a launched entry's asks
//! (docs/application-model.md § Asks and declarations, § Grants): which asks
//! a launch grants within its job's ceiling, which it refers to the leader,
//! and which it withholds.
//!
//! An identity's [`Rules`] are the defaults, or, when an image grant names
//! its identity and entry, the grant: the asks the grant names are granted,
//! with each ask one of them covers (`covers`), and every other ask the
//! defaults leave to consent is withheld, since the grant is the identity's
//! ceiling. A launch applies the stricter of the child's rules and those of
//! every identity on its job's creation path ([`Rules::stricter`]): each
//! launch view keeps the fold of its path, so a rule a job's own app holds is
//! never relaxed by a child it starts. The session's image grants are held as
//! [`SessionGrants`], taken only from a body whose digest is the one sessiond
//! accepted. Nothing here makes a syscall.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use app_manifest::Ask;
use app_manifest::forms::NAMED_ASKS;
use objsig::enrol::Pin;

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
/// `temp`, `runtime` and every `volume:<name>`, whatever its name. No other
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
/// path: one rule per one-word ask, a rule for every volume, a rule for every
/// other ask with a name, and the asks with a name whose rule differs from
/// the one for their kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules
{
    named: [Rule; NAMED],
    /// The rule of a volume that [`Self::exceptions`] does not list.
    volumes: Rule,
    /// The rule of a space or a named capability that
    /// [`Self::exceptions`] does not list.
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
            // A volume's name does not enter whether an ask covers it.
            if covers(&ask, &Ask::Volume(&[]))
            {
                rules.volumes = Rule::Granted;
            }
        }
        let (volumes, otherwise) = (rules.volumes, rules.otherwise);
        rules
            .exceptions
            .retain(|(param, rule)| *rule != base_of(param, volumes, otherwise));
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
        let base = if matches!(ask, Ask::Volume(_))
        {
            self.volumes
        }
        else
        {
            self.otherwise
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
        let otherwise = self.otherwise.max(other.otherwise);
        let mut exceptions: Vec<(Param, Rule)> = Vec::new();
        for (param, _) in self.exceptions.iter().chain(&other.exceptions)
        {
            if exceptions.iter().any(|(held, _)| held == param)
            {
                continue;
            }
            let rule = self.param_rule(param).max(other.param_rule(param));
            if rule != base_of(param, volumes, otherwise)
            {
                exceptions.push((param.clone(), rule));
            }
        }
        Self {
            named,
            volumes,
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
        base_of(param, self.volumes, self.otherwise)
    }

    /// The asks of `asks` these rules withhold, in order: what a launch
    /// logs as asked beyond the grant.
    pub fn withheld<'s, 'a>(&'s self, asks: &'s [Ask<'a>]) -> impl Iterator<Item = &'s Ask<'a>>
    {
        asks.iter()
            .filter(move |ask| self.rule(ask) == Rule::Withheld)
    }
}

/// The rule for `param`'s kind: `volumes` for a volume, `otherwise` for a
/// space or a named capability.
const fn base_of(param: &Param, volumes: Rule, otherwise: Rule) -> Rule
{
    match param
    {
        Param::Volume(_) => volumes,
        Param::Space(_) | Param::Capability(_) => otherwise,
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
    let label = |b: &u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'+' | b'-');
    let name = core::str::from_utf8(profile)
        .ok()
        .filter(|name| !name.is_empty() && name.as_bytes().iter().all(label))?;
    let dir = sessiond_config::GRANTS_DIR;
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

/// The SHA-512 of a body, as the grants file's index line and procmgr's
/// verified read state it.
pub type Digest = [u8; 64];

/// Why a session's image grants were not taken: the session runs on the
/// defaults alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotTaken
{
    /// The body read is not the one sessiond accepted under the grants
    /// directory's index.
    Digest,
    /// The body does not decode (`sessiond_config::Error`).
    Decode(sessiond_config::Error),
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
        sessiond_config::grants::decode(profile, body).map_err(NotTaken::Decode)?;
        Ok(Self {
            profile: profile.to_vec(),
            text: body.to_vec(),
            pin: *pin,
        })
    }

    /// The rules of the entry `entry` of the app `identifier` under the
    /// root `pin`: its grant's when a line names it and `pin` is the one
    /// that verified the grants, the defaults otherwise.
    #[must_use]
    pub fn rules(&self, pin: &Pin, identifier: &[u8], entry: &[u8]) -> Rules
    {
        if *pin != self.pin
        {
            return Rules::defaults();
        }
        let (Ok(identifier), Ok(entry)) = (
            core::str::from_utf8(identifier),
            core::str::from_utf8(entry),
        )
        else
        {
            return Rules::defaults();
        };
        // The text decoded when it was taken, and nothing changes it since.
        let Ok(grants) = sessiond_config::grants::decode(&self.profile, &self.text)
        else
        {
            return Rules::defaults();
        };
        grants
            .for_entry(identifier, entry)
            .map_or_else(Rules::defaults, |grant| Rules::granting(grant.asks()))
    }
}

/// The rules of an entry in a session whose image grants are `grants`,
/// none when the session took none.
#[must_use]
pub fn rules_of(grants: Option<&SessionGrants>, pin: &Pin, identifier: &[u8], entry: &[u8])
-> Rules
{
    grants.map_or_else(Rules::defaults, |grants| {
        grants.rules(pin, identifier, entry)
    })
}

#[cfg(test)]
mod tests;
