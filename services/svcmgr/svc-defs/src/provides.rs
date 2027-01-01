// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/provides.rs

//! The grammar of one `provides = ...` entry of a `.svc` recipe and the badge
//! svcmgr stamps on the SEND it publishes for it
//! (`services/svcmgr/docs/service-definitions.md` § `provides`).
//!
//! An entry is a name, alone, or with one suffix after a `:`,
//! `<kind>[+<right>]...[:grant]`: a kind of the provider's endpoint and rights
//! of that kind, each by its name, which the provider's row of [`PROVIDERS`]
//! defines. The badge is the kind and the rights over the identity
//! [`PROVIDED_IDENTITY`] (docs/capability-model.md § Kind and rights pattern),
//! and `:grant` publishes the SEND with `GRANT`. A name that is a number, a
//! raw bit position, is refused, and so is the stop kind
//! (`ipc::stop_labels::STOP_AUTHORITY`), which svcmgr alone mints.
//!
//! Each right is served on one of the provider's endpoints ([`Endpoint`]),
//! which its row states, and svcmgr publishes the entry's SEND on that one. An
//! entry naming rights served on two endpoints is refused.
//!
//! [`entry`] reads an entry with no allocation, so its proofs take every
//! entry up to their bounds (`crate::property`).

use ipc::badge::{Badge, Kind, Rights};

/// The identity of every badge an entry naming a kind mints: nonzero, so the
/// badge is nonzero even for the client kind with no rights, and the SEND is
/// badged, so its holder cannot badge it.
pub const PROVIDED_IDENTITY: u64 = 1;

/// The endpoint of a provider that an entry's SEND is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endpoint
{
    /// The service endpoint, which svcmgr makes for every provider.
    Service,
    /// The shutdown endpoint, which svcmgr makes for a provider an entry of
    /// whose recipe names a right served on it, so no caller of the service
    /// endpoint stands ahead of a shutdown request.
    Shutdown,
}

/// svcmgr's source capability of each of a provider's endpoints, 0 where it
/// made none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Endpoints
{
    /// The service endpoint's source.
    pub service: u64,
    /// The shutdown endpoint's source.
    pub shutdown: u64,
}

impl Endpoints
{
    /// The source of the endpoint `endpoint`.
    #[must_use]
    pub const fn of(self, endpoint: Endpoint) -> u64
    {
        match endpoint
        {
            Endpoint::Service => self.service,
            Endpoint::Shutdown => self.shutdown,
        }
    }
}

/// A right of a kind, by the name a recipe gives it.
#[derive(Clone, Copy, Debug)]
pub struct NamedRight
{
    /// The name a recipe gives the right.
    pub name: &'static str,
    /// The right.
    pub right: Rights,
    /// The endpoint that serves the right.
    pub endpoint: Endpoint,
}

/// The right `right` of the service endpoint, named `name`.
const fn right(name: &'static str, right: Rights) -> NamedRight
{
    NamedRight {
        name,
        right,
        endpoint: Endpoint::Service,
    }
}

/// A kind of a provider's endpoint that a recipe may name, with its rights.
#[derive(Clone, Copy, Debug)]
pub struct NamedKind
{
    /// The name a recipe gives the kind.
    pub name: &'static str,
    /// The kind.
    pub kind: Kind,
    /// Every right of the kind a recipe may name.
    pub rights: &'static [NamedRight],
}

/// The kinds a provider's recipe may name in its `provides` entries.
#[derive(Clone, Copy, Debug)]
pub struct Provider
{
    /// The provider's service name, its recipe's stem.
    pub service: &'static str,
    /// The kinds its entries may name: those of its endpoint's row of the
    /// table in docs/capability-model.md § Kind and rights pattern that a
    /// holder may seed, never the stop kind.
    pub kinds: &'static [NamedKind],
    /// The right of its client kind that admits the shutdown request
    /// (`ipc::pwrmgr_labels::SHUTDOWN`) on its service endpoint, `None` when
    /// it serves no such request: what a shutdown actuator's entry carries
    /// ([`actuates`]).
    pub shutdown_request: Option<Rights>,
}

/// The client kind with no named right.
const CLIENT_ONLY: &[NamedKind] = &[client(&[])];

/// The client kind with the rights `rights`.
const fn client(rights: &'static [NamedRight]) -> NamedKind
{
    NamedKind {
        name: "client",
        kind: Kind::CLIENT,
        rights,
    }
}

/// Every provider whose recipe may name kinds, by its service name, with the
/// rights of its endpoint's client kind
/// (docs/capability-model.md § Kind and rights pattern). A provider with no
/// row provides bare names alone.
pub const PROVIDERS: &[Provider] = &[
    Provider {
        service: "acpid",
        kinds: &[client(&[right(
            "power",
            ipc::acpid_labels::POWER_AUTHORITY,
        )])],
        shutdown_request: None,
    },
    Provider {
        service: "crashd",
        kinds: &[client(&[right(
            "live-core",
            ipc::crashd_labels::LIVE_CORE_AUTHORITY,
        )])],
        shutdown_request: None,
    },
    Provider {
        service: "pwrmgr",
        kinds: &[client(&[
            right("shutdown", ipc::pwrmgr_labels::SHUTDOWN_AUTHORITY),
            right("suspend", ipc::pwrmgr_labels::SUSPEND_AUTHORITY),
        ])],
        shutdown_request: Some(ipc::pwrmgr_labels::SHUTDOWN_AUTHORITY),
    },
    Provider {
        service: "sessiond",
        kinds: &[client(&[
            right("operator", ipc::sessiond_labels::OPERATOR_AUTHORITY),
            NamedRight {
                name: "shutdown",
                right: ipc::sessiond_labels::SHUTDOWN_AUTHORITY,
                endpoint: Endpoint::Shutdown,
            },
            right("console", ipc::sessiond_labels::CONSOLE_AUTHORITY),
            right("remote", ipc::sessiond_labels::REMOTE_AUTHORITY),
        ])],
        shutdown_request: None,
    },
    Provider {
        service: "stopsrc",
        kinds: CLIENT_ONLY,
        shutdown_request: None,
    },
    Provider {
        service: "swapd",
        kinds: CLIENT_ONLY,
        shutdown_request: None,
    },
    Provider {
        service: "timed",
        kinds: CLIENT_ONLY,
        shutdown_request: None,
    },
];

/// The name of the stop kind, refused in every entry.
pub const STOP_KIND_NAME: &str = "stop";

/// The provider row of `service`, if its recipe may name kinds.
#[must_use]
pub fn provider(service: &str) -> Option<&'static Provider>
{
    PROVIDERS.iter().find(|p| p.service == service)
}

/// One entry read: the name's length, the badge, whether the SEND is
/// published with `GRANT`, and the endpoint it is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry
{
    /// The length of the name, the entry's bytes before its first `:`.
    pub name_len: usize,
    /// The badge svcmgr stamps on the SEND it publishes; `0` for a bare name.
    pub badge: u64,
    /// Whether svcmgr publishes the SEND with `GRANT`.
    pub grant: bool,
    /// The endpoint the SEND is on: the one that serves the entry's rights,
    /// the service endpoint for an entry naming none.
    pub endpoint: Endpoint,
}

/// Why an entry is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal
{
    /// The name is empty or longer than `ipc::svcmgr_labels::NAME_MAX`.
    Name,
    /// A suffix piece is empty, or a suffix is not of the form.
    Suffix,
    /// A kind or right is a number: a raw bit position.
    RawBit,
    /// The entry names the stop kind.
    StopKind,
    /// The provider names no kind a recipe may name.
    NoKinds,
    /// The kind is not one the provider defines.
    UnknownKind,
    /// The right is not one the kind defines.
    UnknownRight,
    /// A right is named twice.
    RepeatedRight,
    /// The entry names rights served on two endpoints.
    TwoEndpoints,
}

impl Refusal
{
    /// The message the parse error carries.
    #[must_use]
    pub const fn message(self) -> &'static str
    {
        match self
        {
            Self::Name => "provides name must be non-empty and <= NAME_MAX bytes",
            Self::Suffix =>
            {
                "provides suffix must be a kind with its rights, then :grant or nothing"
            }
            Self::RawBit => "provides names a kind and rights, not a raw bit position",
            Self::StopKind => "provides cannot name the stop kind, which svcmgr alone mints",
            Self::NoKinds => "provides names a kind, but the provider defines none a recipe names",
            Self::UnknownKind => "provides names a kind its provider does not define",
            Self::UnknownRight => "provides names a right its kind does not define",
            Self::RepeatedRight => "provides names a right twice",
            Self::TwoEndpoints => "provides names rights its provider serves on two endpoints",
        }
    }
}

/// The index of the first `byte` in `bytes`, if any.
fn find(bytes: &[u8], byte: u8) -> Option<usize>
{
    bytes.iter().position(|&b| b == byte)
}

/// Whether `piece` is a number: one or more ASCII digits.
fn is_number(piece: &[u8]) -> bool
{
    !piece.is_empty() && piece.iter().all(u8::is_ascii_digit)
}

/// Read one `provides` entry `token` of the recipe of service `service`.
///
/// # Errors
///
/// The [`Refusal`] of the first rule the entry breaks, in the order the
/// variants list them.
pub fn entry(service: &str, token: &[u8]) -> Result<Entry, Refusal>
{
    let (name_len, suffix) = match find(token, b':')
    {
        Some(at) => (at, token.get(at.saturating_add(1)..)),
        None => (token.len(), None),
    };
    if name_len == 0 || name_len > ipc::svcmgr_labels::NAME_MAX
    {
        return Err(Refusal::Name);
    }
    let Some(suffix) = suffix
    else
    {
        return Ok(Entry {
            name_len,
            badge: 0,
            grant: false,
            endpoint: Endpoint::Service,
        });
    };
    let (badge, grant, endpoint) = kind_suffix(service, suffix)?;
    Ok(Entry {
        name_len,
        badge,
        grant,
        endpoint,
    })
}

/// Read a suffix naming a kind: `<kind>[+<right>]...[:grant]`, into the badge,
/// whether it asks for `GRANT`, and the endpoint its rights are served on.
fn kind_suffix(service: &str, suffix: &[u8]) -> Result<(u64, bool, Endpoint), Refusal>
{
    let (spec, grant) = match find(suffix, b':')
    {
        Some(at) =>
        {
            if suffix.get(at.saturating_add(1)..) != Some(b"grant".as_slice())
            {
                return Err(Refusal::Suffix);
            }
            (suffix.get(..at).unwrap_or_default(), true)
        }
        None => (suffix, false),
    };
    let mut pieces = spec.split(|&b| b == b'+');
    let kind_name = pieces.next().unwrap_or_default();
    if kind_name.is_empty()
    {
        return Err(Refusal::Suffix);
    }
    if is_number(kind_name)
    {
        return Err(Refusal::RawBit);
    }
    if kind_name == STOP_KIND_NAME.as_bytes()
    {
        return Err(Refusal::StopKind);
    }
    let kinds = provider(service).ok_or(Refusal::NoKinds)?.kinds;
    let kind = kinds
        .iter()
        .find(|k| k.name.as_bytes() == kind_name)
        .ok_or(Refusal::UnknownKind)?;
    let mut rights = Rights::NONE;
    let mut endpoint = None;
    let mut split = false;
    for piece in pieces
    {
        if piece.is_empty()
        {
            return Err(Refusal::Suffix);
        }
        if is_number(piece)
        {
            return Err(Refusal::RawBit);
        }
        let named = kind
            .rights
            .iter()
            .find(|r| r.name.as_bytes() == piece)
            .ok_or(Refusal::UnknownRight)?;
        if rights.contains(named.right)
        {
            return Err(Refusal::RepeatedRight);
        }
        rights = rights.union(named.right);
        split |= *endpoint.get_or_insert(named.endpoint) != named.endpoint;
    }
    if split
    {
        return Err(Refusal::TwoEndpoints);
    }
    let badge = Badge::with_identity_bits(kind.kind, rights, PROVIDED_IDENTITY).raw();
    Ok((badge, grant, endpoint.unwrap_or(Endpoint::Service)))
}

/// Whether an entry of `service` of badge `badge` can be a shutdown
/// actuator's: the client kind carrying the right that admits the shutdown
/// request on the service's endpoint ([`Provider::shutdown_request`]), which
/// the actuator's gate tests. A right that admits another request does not
/// do: svcmgr would call through the entry and be refused. The entry is
/// published without `GRANT` too, since the shutdown request moves no cap
/// and the actuator's name gives its seeders none, which the caller checks
/// (`services/svcmgr/docs/service-definitions.md` § `shutdown_actuator`).
#[must_use]
pub fn actuates(service: &str, badge: u64) -> bool
{
    let badge = Badge::from_raw(badge);
    badge.kind().code() == Kind::CLIENT.code()
        && provider(service)
            .and_then(|p| p.shutdown_request)
            .is_some_and(|right| badge.rights().contains(right))
}

/// Whether an entry of badge `badge` is authority svcmgr publishes seed-only:
/// a badge with a kind or a right (bits 48 to 63). An entry published with `GRANT` is seed-only too
/// ([`crate::ProvidedName::seed_only`]). `QUERY_ENDPOINT` answers such a name
/// `UNKNOWN_NAME`; every other entry is public.
#[must_use]
pub const fn badge_is_authority(badge: u64) -> bool
{
    badge >> ipc::badge::IDENTITY_BITS != 0
}

/// Bounded proofs of the entry grammar's contract (`crate::property`,
/// docs/testing.md § Bounded verification, Parser proofs): [`entry`] reads an
/// entry exactly as the property's own reading of the grammar does, with the
/// same badge or the same refusal, on every entry up to the bounds below. An
/// entry is read with no state from another, so the proofs take one entry
/// whole. What lies outside them is the split of a `provides` value into its
/// entries at whitespace and the copy of each name, in `crate::parse::parse`,
/// and the refusal of a name past `NAME_MAX` (64 bytes), longer than the
/// bounds; the fuzz target `svcmgr-defs`, the replay of the checked-in
/// inputs and the unit tests check them.
#[cfg(kani)]
mod proofs
{
    use crate::property;

    /// Every entry of at most 20 bytes of the recipe of a provider whose
    /// entries may name a kind with no right (stopsrc) is read exactly: 20
    /// bytes hold a one-byte name with the longest suffix the provider's row
    /// admits, `:client:grant`, a right after it, and each refusal of a
    /// suffix. The longest loop is a search over the entry's bytes, so an
    /// unwind bound of the length and two covers it.
    #[kani::proof]
    #[kani::unwind(22)]
    fn every_short_entry_of_a_kind_provider_is_read_exactly()
    {
        let bytes: [u8; 20] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::entry_holds("stopsrc", &bytes[..len]);
    }

    /// Every entry of at most 20 bytes of the recipe of a provider whose
    /// client kind has a right (acpid, `power`) is read exactly: 20 bytes hold
    /// a one-byte name with the right named once and `:grant`
    /// (`a:client+power:grant`, 20 bytes), the right named twice
    /// (`a:client+power+power`, 20), a right the kind does not define, and a
    /// raw bit position in place of a right. The longest loop is a search over
    /// the entry's bytes, so an unwind bound of the length and two covers it.
    #[kani::proof]
    #[kani::unwind(22)]
    fn every_short_entry_of_a_provider_with_a_right_is_read_exactly()
    {
        let bytes: [u8; 20] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::entry_holds("acpid", &bytes[..len]);
    }

    /// Every entry of at most 12 bytes of the recipe of a provider with no row
    /// is read exactly: 12 bytes hold a name with a kind suffix
    /// (`:client`, 7 bytes), which such a provider refuses.
    #[kani::proof]
    #[kani::unwind(14)]
    fn every_short_entry_of_a_provider_with_no_row_is_read_exactly()
    {
        let bytes: [u8; 12] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::entry_holds("x", &bytes[..len]);
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn read(service: &str, token: &str) -> Result<Entry, Refusal>
    {
        entry(service, token.as_bytes())
    }

    // Defect caught: a verb-bit suffix still read as a badge once every
    // provider names kinds, or a bare entry minted badged.
    #[test]
    fn the_verb_bit_suffixes_are_refused()
    {
        for service in ["pwrmgr", "stopsrc"]
        {
            for token in ["p.off:auth", "p.op:grant", "p.no:deny"]
            {
                assert_eq!(read(service, token), Err(Refusal::UnknownKind), "{token}");
            }
            assert_eq!(
                read(service, "p.pub"),
                Ok(Entry {
                    name_len: 5,
                    badge: 0,
                    grant: false,
                    endpoint: Endpoint::Service
                })
            );
        }
        assert_eq!(read("x", "p.off:auth"), Err(Refusal::NoKinds));
    }

    // Defect caught: a provider's right minted as another bit than its
    // protocol's constant, so the provider's gate refuses the holder it was
    // meant to serve or serves one it was not.
    #[test]
    fn each_named_right_mints_its_protocol_constant()
    {
        for (service, token, right) in [
            (
                "acpid",
                "a:client+power",
                ipc::acpid_labels::POWER_AUTHORITY,
            ),
            (
                "crashd",
                "c:client+live-core",
                ipc::crashd_labels::LIVE_CORE_AUTHORITY,
            ),
            (
                "pwrmgr",
                "p:client+shutdown",
                ipc::pwrmgr_labels::SHUTDOWN_AUTHORITY,
            ),
            (
                "pwrmgr",
                "p:client+suspend",
                ipc::pwrmgr_labels::SUSPEND_AUTHORITY,
            ),
            (
                "sessiond",
                "s:client+operator",
                ipc::sessiond_labels::OPERATOR_AUTHORITY,
            ),
        ]
        {
            let badge = Badge::new(Kind::CLIENT, right, PROVIDED_IDENTITY)
                .unwrap()
                .raw();
            assert_eq!(read(service, token).map(|e| e.badge), Ok(badge), "{token}");
            assert!(badge_is_authority(badge));
        }
        assert_eq!(
            read("sessiond", "s:client+operator+operator"),
            Err(Refusal::RepeatedRight)
        );
    }

    // Defect caught: sessiond's shutdown name published on its service
    // endpoint, where an operator SEND's holders queue ahead of END_SESSIONS,
    // or another name on the shutdown endpoint, whose one thread its holder
    // could then keep from it; or one SEND asked to reach both.
    #[test]
    fn a_right_is_served_on_the_endpoint_its_row_states()
    {
        let endpoint = |service, token| read(service, token).map(|e| e.endpoint);
        assert_eq!(
            endpoint("sessiond", "s:client+shutdown"),
            Ok(Endpoint::Shutdown)
        );
        for token in [
            "s",
            "s:client",
            "s:client+operator+remote:grant",
            "s:client+operator+console:grant",
        ]
        {
            assert_eq!(
                endpoint("sessiond", token),
                Ok(Endpoint::Service),
                "{token}"
            );
        }
        for token in [
            "s:client+shutdown+operator",
            "s:client+operator+shutdown:grant",
        ]
        {
            assert_eq!(
                endpoint("sessiond", token),
                Err(Refusal::TwoEndpoints),
                "{token}"
            );
        }
        for row in PROVIDERS.iter().filter(|p| p.service != "sessiond")
        {
            for named in row.kinds.iter().flat_map(|k| k.rights)
            {
                assert_eq!(named.endpoint, Endpoint::Service, "{}", row.service);
            }
        }
    }

    // Defect caught: a kind entry minted with another kind, rights or a zero
    // identity, or without `GRANT` where it asks for it.
    #[test]
    fn a_kind_entry_mints_its_kind_over_the_provided_identity()
    {
        let client = Badge::new(Kind::CLIENT, Rights::NONE, PROVIDED_IDENTITY)
            .unwrap()
            .raw();
        assert_eq!(
            read("stopsrc", "stopsrc.ctl:client").map(|e| (e.badge, e.grant)),
            Ok((client, false))
        );
        assert_eq!(
            read("sessiond", "s.x:client:grant").map(|e| (e.badge, e.grant)),
            Ok((client, true))
        );
        assert!(!badge_is_authority(client));
        assert!(badge_is_authority(
            Badge::new(Kind::CLIENT, Rights::bit::<0>(), 1)
                .unwrap()
                .raw()
        ));
    }

    // Defect caught: a recipe that names a kind its provider does not define
    // seeding a badge of it.
    #[test]
    fn a_kind_the_provider_does_not_define_is_refused()
    {
        assert_eq!(read("stopsrc", "s:handle"), Err(Refusal::UnknownKind));
        assert_eq!(read("x", "p:client"), Err(Refusal::NoKinds));
        assert_eq!(read("pwrmgr", "p:client+power"), Err(Refusal::UnknownRight));
        assert_eq!(
            read("stopsrc", "s:client+query"),
            Err(Refusal::UnknownRight)
        );
    }

    // Defect caught: a raw bit position, or the stop kind, read as a badge.
    #[test]
    fn a_raw_bit_position_and_the_stop_kind_are_refused()
    {
        assert_eq!(read("stopsrc", "s:63"), Err(Refusal::RawBit));
        assert_eq!(read("stopsrc", "s:client+3"), Err(Refusal::RawBit));
        assert_eq!(read("stopsrc", "s:stop"), Err(Refusal::StopKind));
        assert_eq!(read("x", "s:stop"), Err(Refusal::StopKind));
    }

    #[test]
    fn a_malformed_suffix_is_refused()
    {
        for token in [
            "s:",
            "s:client+",
            "s:+client",
            "s:client:",
            "s:client:auth",
            "s::",
        ]
        {
            assert_eq!(read("stopsrc", token), Err(Refusal::Suffix), "{token}");
        }
        // A verb-bit word is no kind.
        assert_eq!(read("stopsrc", "s:auth:grant"), Err(Refusal::UnknownKind));
        assert_eq!(read("stopsrc", ":client"), Err(Refusal::Name));
        let long = "x".repeat(ipc::svcmgr_labels::NAME_MAX + 1);
        assert_eq!(read("stopsrc", &long), Err(Refusal::Name));
    }

    // Defect caught: a provider row that lets a recipe seed the stop kind, or
    // a kind outside the layout.
    #[test]
    fn no_provider_row_names_the_stop_kind()
    {
        for p in PROVIDERS
        {
            assert!(!p.kinds.is_empty(), "{}", p.service);
            for k in p.kinds
            {
                assert_ne!(k.kind, ipc::stop_labels::STOP_AUTHORITY, "{}", p.service);
                assert_ne!(k.name, STOP_KIND_NAME, "{}", p.service);
                assert!(!is_number(k.name.as_bytes()));
            }
        }
    }
}
