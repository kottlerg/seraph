// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/lib.rs

//! Codec and verifier of Seraph's signed objects: the signature trailer, the
//! certificate, the trust store, and the verification policy of
//! [docs/signing.md](../../../docs/signing.md).
//!
//! `no_std`, no allocation; its one dependency is `shared/crypto`. Every
//! parser is a total function over an arbitrary byte slice: it reads only
//! inside the slice, never panics, and refuses anything the format does not
//! define. The `property` module holds the parsers ([`split`], [`Attributes::parse`],
//! [`Certificate::parse`], [`TrustStore::parse`],
//! [`enrol::EnrolledStore::parse`], [`enrol::TrustRequest::parse`],
//! [`Index::parse_as`]) to their contracts, which the fuzz target `objsig`
//! checks, and the `proofs` modules of their files but `index`'s
//! (docs/testing.md § Fuzzing, § Bounded verification).
//! The encoders write into a caller's buffer and refuse what the parsers
//! would refuse, so an encoded object always parses.
//!
//! - [`trailer`]: the signed object, `body || records || footer`; [`split`]
//!   parses it, [`encode_trailer`] writes a trailer.
//! - [`composite`]: the composite signature, Ed25519 and ML-DSA-65, that
//!   every record and certificate carries.
//! - [`attrs`]: the signed attributes a record's signature covers.
//! - [`cert`]: the fixed-layout certificate, of version 2 or 3, an anchor
//!   issues to an intermediate or a signing key, or an intermediate to a
//!   signing key.
//! - [`prefix`]: the identifier prefix a version-3 certificate carries.
//! - [`store`]: the trust store: anchors, revoked key ids, security floor.
//! - [`enrol`]: the trust store enrolled in firmware storage, the change
//!   request that alters it, and its merge with the built-in store.
//! - [`embed`]: the trust store as the bootloader image embeds it.
//! - [`name`]: the canonical form of the name an object is signed under.
//! - [`index`]: the signed index of a configuration or drivers directory's
//!   files, and of the bootstrap bundle's entries.
//! - [`verify()`]: the verifier and its policy.

#![no_std]

pub mod app;
pub mod attrs;
pub mod cert;
pub mod composite;
pub mod embed;
pub mod enrol;
pub mod index;
pub mod name;
pub mod prefix;
#[cfg(any(test, kani, fuzzing))]
pub mod property;
pub mod store;
pub mod trailer;
pub mod trust;
pub mod verify;

mod wire;

#[cfg(test)]
mod testutil;

pub use attrs::Attributes;
pub use cert::{Certificate, CertificateBody};
pub use index::{INDEX_NAME, Index, IndexError, Names, Statement};
pub use name::{
    NAME_MAX, name_is_canonical, name_is_component, name_is_install_path, name_is_relative_path,
};
pub use store::{Anchor, AnchorSpec, BuiltinLock, Enrolment, TrustStore};
pub use trailer::{Chain, Record, RecordSpec, Records, Signed, encode_trailer, split, trailer_len};
pub use trust::{
    AnchorSet, Anchors, Holder, SET_MAX, Scoped, TrustError, encode_trust_file, parse_trust_file,
    root_holder, root_usage,
};
pub use verify::{
    CERTIFICATE_CACHE_LEN, CertificateCache, Expectation, RecordFailure, Refusal, Verified, verify,
    verify_cached,
};

/// Length in bytes of a key id: the first 16 bytes of the SHA-512 of a key.
pub const KEY_ID_LEN: usize = 16;

/// A key id ([`KEY_ID_LEN`] bytes).
pub type KeyId = [u8; KEY_ID_LEN];

/// A composite public key: the Ed25519 public key, then the ML-DSA-65 public
/// key ([`composite`]).
pub type PublicKey = [u8; composite::PUBLIC_KEY_LEN];

/// A composite signature: the Ed25519 signature, then the ML-DSA-65 signature
/// ([`composite`]).
pub type Signature = [u8; composite::SIGNATURE_LEN];

/// The key id of a composite public key: the first [`KEY_ID_LEN`] bytes of
/// the SHA-512 of the whole key, both halves.
#[must_use]
pub fn key_id(key: &PublicKey) -> KeyId
{
    let mut id = [0u8; KEY_ID_LEN];
    for (out, byte) in id.iter_mut().zip(crypto::sha512(key))
    {
        *out = byte;
    }
    id
}

/// A role an object may be loaded in, which a record's role set grants
/// ([docs/signing.md](../../../docs/signing.md) § Signed Attributes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Role
{
    /// The kernel image.
    Kernel = 1,
    /// The object of the bundle's `init` slot.
    Init = 2,
    /// An object the bootloader may load as a bundle entry other than
    /// `init` and outside `/system/config/`.
    BootModule = 3,
    /// A service image.
    Service = 4,
    /// A driver image.
    Driver = 5,
    /// A program image.
    Program = 6,
    /// A data file procmgr verifies for its reader.
    Data = 7,
    /// A policy-bearing configuration file procmgr verifies for its
    /// consumer, or the index of a directory of them; and a bundle entry
    /// under `/system/config/`, a platform table excepted, which the bootloader
    /// verifies.
    Configuration = 8,
    /// A change request to the trust store enrolled in firmware storage,
    /// which the bootloader applies with no one present
    /// ([`enrol`]).
    Enrolment = 9,
    /// An app's seal.
    App = 10,
    /// A file of a machine's provisioning statement, or its index.
    MachineConfiguration = 11,
    /// An owner's trust file, the index of its trust directory, or its set.
    OwnerTrust = 12,
    /// The bundle's boot policy or its index as a machine's local signer
    /// signs them, or the per-machine storage statement.
    BootConfiguration = 13,
}

impl Role
{
    /// Every role, in bit order.
    pub const ALL: [Self; 13] = [
        Self::Kernel,
        Self::Init,
        Self::BootModule,
        Self::Service,
        Self::Driver,
        Self::Program,
        Self::Data,
        Self::Configuration,
        Self::Enrolment,
        Self::App,
        Self::MachineConfiguration,
        Self::OwnerTrust,
        Self::BootConfiguration,
    ];

    /// The role whose number is `number`, as a role word on the wire names
    /// it; `None` for a number no role has.
    #[must_use]
    pub const fn from_number(number: u64) -> Option<Self>
    {
        let mut rest: &[Self] = &Self::ALL;
        while let [role, tail @ ..] = rest
        {
            if *role as u64 == number
            {
                return Some(*role);
            }
            rest = tail;
        }
        None
    }

    /// The role's bit in a [`RoleSet`] and in a usage mask.
    const fn bit(self) -> u32
    {
        1u32.wrapping_shl(self as u32)
    }
}

/// The architecture a signed object is built for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Arch
{
    /// x86-64.
    X86_64 = 1,
    /// riscv64.
    Riscv64 = 2,
}

impl Arch
{
    /// The architecture a wire value names; `None` for a value no
    /// architecture has.
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self>
    {
        match value
        {
            1 => Some(Self::X86_64),
            2 => Some(Self::Riscv64),
            _ => None,
        }
    }
}

/// A set of [`Role`]s: those a record grants, those a key may sign, or
/// those a caller accepts. Role `n` is bit `n` of the set's 32 bits, as in a
/// usage mask; bit 0, bit 31 (`CERTIFY` in a usage mask) and every bit no
/// role has are clear.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RoleSet(u32);

impl RoleSet
{
    /// No role.
    pub const EMPTY: Self = Self(0);

    /// Every role.
    pub const ALL: Self = Self::of(&Role::ALL);

    /// The roles of the project's release line: kernel, init, boot module,
    /// service, driver, program, data, configuration and enrolment. The
    /// security floor binds a record whose set holds one of them, and no
    /// other ([`Self::binds_floor`], docs/signing.md § Rollback Floor).
    pub const RELEASE_LINE: Self = Self::of(&[
        Role::Kernel,
        Role::Init,
        Role::BootModule,
        Role::Service,
        Role::Driver,
        Role::Program,
        Role::Data,
        Role::Configuration,
        Role::Enrolment,
    ]);

    /// The roles the usage of an anchor marked `MACHINE_LOCAL` may hold,
    /// beside `CERTIFY`: machine-configuration, owner-trust and
    /// boot-configuration, never configuration or a role that runs code
    /// (docs/signing.md § Trust Store, `MACHINE_LOCAL`).
    pub const MACHINE_LOCAL: Self = Self::of(&[
        Role::MachineConfiguration,
        Role::OwnerTrust,
        Role::BootConfiguration,
    ]);

    /// The roles the usage of a certificate that carries a non-empty prefix
    /// may hold: app alone, whose names are identifiers the prefix
    /// constrains (docs/signing.md § Certificate Format, Prefix).
    pub const PREFIXED: Self = Self::of(&[Role::App]);

    /// The roles the bootloader verifies the bundle's boot policy and its
    /// index in: configuration, as the image's signer signs them, and
    /// boot-configuration, as a machine's local signer does
    /// (docs/signing.md § Configuration, Boot-time configuration).
    pub const BOOT_POLICY: Self = Self::of(&[Role::Configuration, Role::BootConfiguration]);

    /// The roles of a file procmgr's `READ_VERIFIED` hands any reader:
    /// input the reader takes as trusted and never runs. Data,
    /// configuration, machine-configuration, owner-trust and
    /// boot-configuration (docs/signing.md § Verifier Discipline).
    pub const READ_ANY: Self = Self::of(&[
        Role::Data,
        Role::Configuration,
        Role::MachineConfiguration,
        Role::OwnerTrust,
        Role::BootConfiguration,
    ]);

    /// The roles `READ_VERIFIED` takes: [`Self::READ_ANY`], and driver,
    /// whose image a sender reads only when its own signature policy loads
    /// drivers. App is not one: an app's seal is verified when the app is
    /// created, against the set of the process tree it joins, which a read
    /// does not consult.
    pub const READABLE: Self = Self::READ_ANY.union(Self::of(&[Role::Driver]));

    /// The set of the given roles.
    #[must_use]
    pub const fn of(roles: &[Role]) -> Self
    {
        let mut bits = 0u32;
        let mut rest = roles;
        while let [role, tail @ ..] = rest
        {
            bits |= role.bit();
            rest = tail;
        }
        Self(bits)
    }

    /// The set a signed `roles` field encodes; `None` unless it obeys
    /// docs/signing.md § Signed Attributes: no bit outside the roles', at
    /// least one role, and kernel, init, enrolment or app only alone.
    #[must_use]
    pub const fn from_signed(bits: u32) -> Option<Self>
    {
        let set = Self(bits);
        if set.is_signable() { Some(set) } else { None }
    }

    /// Whether the set may be a record's `roles`: no bit outside the
    /// roles', not empty, and a set holding kernel, init, enrolment or app
    /// holds no other role, since its name is a slot name or an identifier,
    /// which names no other role's object.
    #[must_use]
    pub const fn is_signable(self) -> bool
    {
        let slot = Self::of(&[Role::Kernel, Role::Init, Role::Enrolment, Role::App]).0;
        self.0 & !Self::ALL.0 == 0
            && self.0 != 0
            && (self.0 & slot == 0 || self.0.is_power_of_two())
    }

    /// The set's bits, bit `n` for role `n`.
    #[must_use]
    pub const fn bits(self) -> u32
    {
        self.0
    }

    /// Whether the set holds `role`.
    #[must_use]
    pub const fn contains(self, role: Role) -> bool
    {
        self.0 & role.bit() != 0
    }

    /// Whether every role of the set is in `other`.
    #[must_use]
    pub const fn is_subset(self, other: Self) -> bool
    {
        self.0 & !other.0 == 0
    }

    /// Whether the set and `other` hold a role in common.
    #[must_use]
    pub const fn meets(self, other: Self) -> bool
    {
        self.0 & other.0 != 0
    }

    /// The roles both sets hold.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self
    {
        Self(self.0 & other.0)
    }

    /// The roles either set holds.
    #[must_use]
    pub const fn union(self, other: Self) -> Self
    {
        Self(self.0 | other.0)
    }

    /// Whether the security floor binds a record whose `roles` is this set:
    /// it holds a role of [`Self::RELEASE_LINE`], whatever else it holds.
    #[must_use]
    pub const fn binds_floor(self) -> bool
    {
        self.meets(Self::RELEASE_LINE)
    }
}

/// A key's usage mask: the roles it may sign, and whether it may issue
/// certificates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage
{
    /// The roles the key may sign.
    pub roles: RoleSet,
    /// Whether the key may issue certificates (`CERTIFY`, bit 31).
    pub certify: bool,
}

impl Usage
{
    /// The `CERTIFY` bit of a wire usage mask.
    pub const CERTIFY_BIT: u32 = 1 << 31;

    /// The usage a wire mask encodes; `None` when a bit other than a role's
    /// bit or `CERTIFY` is set.
    #[must_use]
    pub fn from_bits(bits: u32) -> Option<Self>
    {
        let roles = bits & !Self::CERTIFY_BIT;
        if roles & !RoleSet::ALL.0 != 0
        {
            return None;
        }
        Some(Self {
            roles: RoleSet(roles),
            certify: bits & Self::CERTIFY_BIT != 0,
        })
    }

    /// The wire mask of the usage.
    #[must_use]
    pub fn to_bits(self) -> u32
    {
        let certify = if self.certify { Self::CERTIFY_BIT } else { 0 };
        self.roles.0 | certify
    }

    /// Whether an anchor marked `MACHINE_LOCAL` may carry the usage: its
    /// roles lie within [`RoleSet::MACHINE_LOCAL`], `CERTIFY` either way.
    #[must_use]
    pub const fn fits_machine_local(self) -> bool
    {
        self.roles.is_subset(RoleSet::MACHINE_LOCAL)
    }
}

const _: () = assert!(
    RoleSet::ALL.0 & Usage::CERTIFY_BIT == 0,
    "no role takes the CERTIFY bit"
);

/// Why an encoder refused to write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError
{
    /// The output buffer is shorter than the encoding.
    BufferTooSmall,
    /// A length does not fit its field, or the encoding would be longer
    /// than a `usize` holds.
    TooLong,
    /// A trailer would hold no record, or more than
    /// [`trailer::MAX_RECORDS`].
    RecordCount,
    /// A name is empty.
    EmptyName,
    /// A record's role set breaks a rule of [`RoleSet::is_signable`].
    Roles,
    /// A certificate's security-version range is empty, or its prefix is
    /// not in its form or is in a version-2 certificate; or a record's
    /// certificates are not a chain the parser takes.
    Certificate,
    /// A trust store holds no anchor, an anchor's label is empty, longer
    /// than [`store::LABEL_LEN`] or holds a NUL, or the anchors or revoked
    /// key ids are not sorted strictly ascending by key id.
    Store,
    /// A body ends in the trailer magic, so its signed object would parse as
    /// a nested trailer.
    NestedTrailer,
    /// An index would not parse under the names it was encoded for (`index::Index::parse_as`), a
    /// directory's or the bundle's.
    Index,
    /// A seal, a set or one of their sub-listings would not parse
    /// ([`app`]).
    App,
}

/// Why a signed object, a record, its attributes or its certificate do not
/// parse ([docs/signing.md](../../../docs/signing.md) § Signed Object Format
/// and § Certificate Format).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError
{
    /// The object is shorter than the footer.
    TooShort,
    /// The footer's magic is not `SERAPHSG`.
    Magic,
    /// The footer's version is not 2.
    Version,
    /// `record_count` is 0 or above [`trailer::MAX_RECORDS`].
    RecordCount,
    /// `records_len` is longer than the object less its footer.
    RecordsLength,
    /// The records overrun the record block or leave bytes of it unused.
    RecordBlock,
    /// A record's fields do not end where its `record_len` does: it is
    /// not 3,397 + `attrs_len` + its certificates' lengths.
    RecordLength,
    /// A record's `algorithm` is not 2 (the composite).
    Algorithm,
    /// A record's `cert_count` is above 2.
    CertificateCount,
    /// The signed attributes are shorter than their fixed part, longer than
    /// a record holds, or not 99 + `name_len` bytes long.
    AttributesLength,
    /// The signed attributes do not begin with their domain tag.
    AttributesDomain,
    /// The signed `roles` is not a set [`RoleSet::from_signed`] accepts.
    Roles,
    /// The signed `arch` names no [`Arch`].
    Arch,
    /// The signed name is empty.
    EmptyName,
    /// A certificate does not begin with the domain tag of a version.
    CertificateDomain,
    /// A certificate is not as long as its version.
    CertificateLength,
    /// A certificate's usage has a bit no role and not `CERTIFY` has.
    CertificateUsage,
    /// A record's certificates hold `CERTIFY` out of its place: the last
    /// certificate holds it, or one before it lacks it.
    CertificateCertify,
    /// A certificate's `max_security_version` is below its
    /// `min_security_version`.
    CertificateRange,
    /// A version-3 certificate's `prefix_len` is above 64, a byte of its
    /// prefix field after the prefix is not NUL, or its prefix is not in the
    /// form of [`prefix::is_prefix`].
    CertificatePrefix,
    /// The body ends in the footer magic: the object holds a nested
    /// trailer.
    NestedTrailer,
}

/// Why a trust store does not parse
/// ([docs/signing.md](../../../docs/signing.md) § Trust Store).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError
{
    /// The blob is shorter than its header, or not exactly as long as its
    /// header, anchors and revoked key ids.
    Length,
    /// The magic is not `SRPHTRST`.
    Magic,
    /// The version is not 3.
    Version,
    /// A byte of the built-in lock is out of its range: a flag other than 0
    /// or 1, an enrolment other than 0, 1 or 2.
    Lock,
    /// `anchor_count` is 0.
    NoAnchor,
    /// An anchor's usage has a bit no role and not `CERTIFY` has.
    AnchorUsage,
    /// An anchor's flags have a bit other than `LOCAL` and `MACHINE_LOCAL`,
    /// or both.
    AnchorFlags,
    /// An anchor's label is empty, is not UTF-8, or has a nonzero byte after
    /// its first NUL.
    Label,
    /// The anchors are not sorted strictly ascending by key id.
    AnchorOrder,
    /// The revoked key ids are not sorted strictly ascending.
    RevokedOrder,
    /// A second anchor carries `MACHINE_LOCAL`.
    MachineLocal,
    /// An anchor carrying `MACHINE_LOCAL` has a usage role outside
    /// [`RoleSet::MACHINE_LOCAL`].
    MachineLocalUsage,
}

#[cfg(test)]
mod tests
{
    extern crate std;
    use std::vec::Vec;

    use super::{Attributes, Certificate, Index, Names, TrustStore, property, split};
    use crate::cert::Version;
    use crate::enrol::{EnrolledStore, TrustRequest};

    /// The checked-in fuzz inputs of the target `objsig`, of the kinds given
    /// (`seeds`, `regressions`).
    fn fuzz_inputs(kinds: &[&str]) -> Vec<Vec<u8>>
    {
        fuzz_inputs_of("objsig", kinds)
    }

    /// The checked-in fuzz inputs of `target`, of the kinds given.
    fn fuzz_inputs_of(target: &str, kinds: &[&str]) -> Vec<Vec<u8>>
    {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz")
            .join(target);
        let mut inputs = Vec::new();
        for kind in kinds
        {
            let Ok(dir) = std::fs::read_dir(root.join(kind))
            else
            {
                continue;
            };
            for entry in dir
            {
                inputs.push(std::fs::read(entry.unwrap().path()).unwrap());
            }
        }
        inputs
    }

    #[test]
    fn every_checked_in_fuzz_input_holds_the_parsers_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in fuzz input found");
        for bytes in &inputs
        {
            property::objsig_holds(bytes);
        }
    }

    #[test]
    fn every_checked_in_app_fuzz_input_holds_the_parsers_contract()
    {
        let inputs = fuzz_inputs_of("objsig-app", &["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in fuzz input found");
        for bytes in &inputs
        {
            property::app_holds(bytes);
        }
    }

    // Defect caught: seeds of `objsig-app` that no longer reach an app
    // format's acceptance, so the fuzz target starts from refusals alone for
    // that format.
    #[test]
    fn the_app_seeds_reach_each_parsers_acceptance()
    {
        use crate::app::{Contents, Item, Line, Listing, Reference, Row, Seal, Set};

        /// Whether `bytes` is a sub-listing of `T` under the reference its
        /// own first item and length give.
        fn listing<'a, T: Item<'a>>(bytes: &'a [u8]) -> bool
        {
            let mut first = bytes.get(18..).unwrap_or_default();
            let Ok(item) = T::read(&mut first)
            else
            {
                return false;
            };
            let reference = Reference {
                first: item.key(),
                len: u32::try_from(bytes.len()).unwrap(),
                digest: &[0; 64],
            };
            Listing::<T>::parse(bytes, &reference, None).is_ok()
        }

        let seeds = fuzz_inputs_of("objsig-app", &["seeds"]);
        let taken = |parse: &dyn Fn(&[u8]) -> bool| seeds.iter().any(|bytes| parse(bytes));
        assert!(
            taken(&|bytes| Seal::parse(bytes)
                .is_ok_and(|seal| matches!(seal.contents, Contents::Inline(_)))),
            "no seed is a seal of inline lines"
        );
        assert!(
            taken(&|bytes| Seal::parse(bytes)
                .is_ok_and(|seal| matches!(seal.contents, Contents::Listings(_)))),
            "no seed is a seal of sub-listings"
        );
        assert!(
            taken(&|bytes| Set::parse(bytes)
                .is_ok_and(|set| matches!(set.contents, Contents::Inline(_)))),
            "no seed is a set of inline rows"
        );
        assert!(
            taken(&|bytes| Set::parse(bytes)
                .is_ok_and(|set| matches!(set.contents, Contents::Listings(_)))),
            "no seed is a set of sub-listings"
        );
        assert!(
            taken(&|bytes| listing::<Line<'_>>(bytes)),
            "no seed is a sub-listing of lines"
        );
        assert!(
            taken(&|bytes| listing::<Row<'_>>(bytes)),
            "no seed is a sub-listing of rows"
        );
        assert!(
            taken(&|bytes| bytes.len() > crate::app::tree::BLOCK_LEN),
            "no seed is a file of more than one block"
        );
    }

    // Defect caught: seeds that no longer reach a parser's acceptance, so the
    // fuzz target starts from refusals alone for that format.
    #[test]
    fn the_seeds_reach_each_parsers_acceptance()
    {
        let seeds = fuzz_inputs(&["seeds"]);
        let taken = |parse: &dyn Fn(&[u8]) -> bool| seeds.iter().any(|bytes| parse(bytes));
        assert!(
            taken(&|bytes| split(bytes).is_ok_and(|signed| signed.records().count() == 2)),
            "no seed is an object of two records"
        );
        for count in 1..=crate::trailer::MAX_CERTIFICATES
        {
            assert!(
                taken(&|bytes| {
                    split(bytes).is_ok_and(|signed| {
                        signed
                            .records()
                            .any(|record| record.certificates.len() == count)
                    })
                }),
                "no seed is an object of a record of {count} certificates"
            );
        }
        assert!(
            taken(&|bytes| Attributes::parse(bytes).is_ok()),
            "no seed is signed attributes"
        );
        for version in [Version::V2, Version::V3]
        {
            assert!(
                taken(&|bytes| {
                    Certificate::parse(bytes).is_ok_and(|parsed| parsed.body.version == version)
                }),
                "no seed is a certificate of {version:?}"
            );
        }
        assert!(
            taken(&|bytes| Certificate::parse(bytes)
                .is_ok_and(|parsed| !parsed.body.prefix.is_empty())),
            "no seed is a certificate with a prefix"
        );
        assert!(
            taken(&|bytes| TrustStore::parse(bytes).is_ok_and(|store| !store.revoked().is_empty())),
            "no seed is a trust store with a revoked key id"
        );
        assert!(
            taken(&|bytes| TrustStore::parse(bytes)
                .is_ok_and(|store| store.lock() != crate::store::BuiltinLock::NONE)),
            "no seed is a trust store with a built-in lock"
        );
        for version in [1, crate::enrol::VERSION]
        {
            assert!(
                taken(&|bytes| EnrolledStore::parse(bytes)
                    .is_ok_and(|store| store.version() == version && !store.is_empty())),
                "no seed is an enrolled store of version {version} with an anchor"
            );
        }
        assert!(
            taken(&|bytes| EnrolledStore::parse(bytes).is_ok_and(|store| {
                store.lock().is_some_and(|lock| lock.lock_root.is_some())
                    && store.entries().any(|entry| entry.machine_local)
            })),
            "no seed is an enrolled store with a lock_root and a MACHINE_LOCAL root"
        );
        assert!(
            taken(&|bytes| TrustRequest::parse(bytes)
                .is_ok_and(|request| request.additions().count() > 0)),
            "no seed is a trust request adding an anchor"
        );
        assert!(
            taken(&|bytes| TrustRequest::parse(bytes).is_ok_and(|request| {
                request.lock().is_some()
                    && !request.keys().is_empty()
                    && request.additions().any(|anchor| anchor.machine_local)
            })),
            "no seed is a trust request with a lock, a carried key and a MACHINE_LOCAL anchor"
        );
        assert!(
            taken(&|bytes| super::property::key_file_holds(
                &bytes.first_chunk::<64>().copied().unwrap_or([0; 64]),
                bytes.get(64..).unwrap_or_default()
            )),
            "no seed is a key file under its pin"
        );
        for names in [Names::Directory, Names::Bundle]
        {
            assert!(
                taken(&|bytes| Index::parse_as(bytes, names).is_ok_and(|index| index.len() > 1)),
                "no seed is an index of {names:?} of two lines"
            );
        }
    }
}
