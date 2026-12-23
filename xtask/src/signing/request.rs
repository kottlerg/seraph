// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/signing/request.rs

//! Trust requests: the file on the ESP, `\EFI\seraph\trust-request`, that
//! asks the bootloader to enrol roots, revoke key ids and change the lock of
//! the trust store it keeps in firmware storage, and carries keys for its key
//! files (docs/signing.md § Trust Store).
//!
//! [`build`] encodes a request of version 2 from its [`Contents`]: the
//! anchors of trust store files, the key ids to revoke, a lock, and keys;
//! unsigned or signed by a signing identity in the enrolment role under
//! `objsig::enrol::REQUEST_NAME`. [`stage`] puts one in the
//! sysroot's ESP, where the next pack's image carries it, and [`clear`] removes
//! it; [`is_request`] is what the ESP check accepts there.
//! [`machine_local_test`] is the request svctest's image carries, which
//! enrols the machine local test root marked `MACHINE_LOCAL`, and
//! [`is_machine_local_test`] knows it by its content.

use std::fs;
use std::path::PathBuf;

use objsig::enrol::{Lock, TrustRequest};
use objsig::{AnchorSpec, KeyId, ParseError, PublicKey, Role, RoleSet, TrustStore};

use super::Signer;
use crate::context::Context as BuildContext;
use crate::error::{Context, Result, bail, ensure, err};

/// The request's file name in the ESP's `\EFI\seraph\`, which the bootloader
/// reads (`core/boot/src/main.rs`).
pub const FILE_NAME: &str = "trust-request";

/// The path of the request staged in the sysroot's ESP.
#[must_use]
pub fn staged_path(ctx: &BuildContext) -> PathBuf
{
    ctx.sysroot_efi_seraph().join(FILE_NAME)
}

/// What a request holds.
#[derive(Clone, Debug, Default)]
pub struct Contents
{
    /// Trust store files whose every anchor the request adds.
    pub add: Vec<Vec<u8>>,
    /// The key ids it revokes.
    pub revoke: Vec<KeyId>,
    /// The lock it asks for: every field of the variable's new lock, with
    /// the `machine_id` and `generation` a loosening names, zero otherwise.
    pub lock: Option<Lock>,
    /// The keys it carries for key files: one a pin of the store already
    /// holds restores its key file, and `lock_root`'s is written with it.
    pub keys: Vec<PublicKey>,
}

/// The keys of every anchor of the trust store file `bytes`, the `index`th
/// named (from 1), in a message.
///
/// # Errors
/// When the store does not parse.
pub fn anchor_keys(bytes: &[u8], index: usize) -> Result<Vec<PublicKey>>
{
    let bytes = super::store::upgrade(bytes);
    let store = TrustStore::parse(&bytes)
        .map_err(|e| err!("trust store {index} does not parse ({e:?})"))?;
    Ok(store.anchors().map(|anchor| *anchor.key).collect())
}

/// A request of `contents`, signed by `signer` in the enrolment role, or
/// unsigned when it is `None`. An anchor two stores hold alike is added once, a
/// key id named twice revoked once, and a key given twice carried once.
///
/// # Errors
/// When a store does not parse, two stores hold one key with different usage,
/// flags or labels, the request is empty or past a bound, or the
/// signature cannot be made (an identity whose certificate lacks the
/// enrolment role).
pub fn build(contents: &Contents, signer: Option<&Signer>) -> Result<Vec<u8>>
{
    let upgraded: Vec<_> = contents
        .add
        .iter()
        .map(|bytes| super::store::upgrade(bytes))
        .collect();
    let mut anchors: Vec<AnchorSpec<'_>> = Vec::new();
    for (index, bytes) in upgraded.iter().enumerate()
    {
        let store = TrustStore::parse(bytes).map_err(|e| {
            err!(
                "trust store {} does not parse ({e:?})",
                index.saturating_add(1)
            )
        })?;
        anchors.extend(store.anchors().map(AnchorSpec::from));
    }
    anchors.sort_by_key(|anchor| objsig::key_id(anchor.key));
    anchors.dedup();
    if let Some(pair) = anchors
        .array_windows::<2>()
        .find(|[one, other]| objsig::key_id(one.key) == objsig::key_id(other.key))
    {
        bail!(
            "the trust stores hold the anchor {} with different usage, flags or labels",
            super::store::hex(&objsig::key_id(pair[0].key))
        );
    }
    let mut revoked = contents.revoke.clone();
    revoked.sort_unstable();
    revoked.dedup();
    let mut keys: Vec<&PublicKey> = contents.keys.iter().collect();
    keys.sort_by_key(|key| objsig::key_id(key));
    keys.dedup_by_key(|key| objsig::key_id(key));
    ensure!(
        !anchors.is_empty() || !revoked.is_empty() || contents.lock.is_some() || !keys.is_empty(),
        "a trust request adds an anchor, revokes a key id, asks for a lock or carries a key"
    );
    let len = TrustRequest::encoded_len(anchors.len(), revoked.len(), keys.len())
        .map_err(|e| err!("the request is too long to encode ({e:?})"))?;
    let mut body = vec![0u8; len];
    TrustRequest::encode(contents.lock.as_ref(), &anchors, &revoked, &keys, &mut body).map_err(
        |e| {
            err!(
                "encoding the request ({e:?}): at most {} anchors, {} key ids and {} keys, \
                 sorted, no anchor revoked, at most one MACHINE_LOCAL",
                objsig::enrol::MAX_ANCHORS,
                objsig::enrol::MAX_REVOKED,
                objsig::enrol::MAX_KEYS
            )
        },
    )?;
    match signer
    {
        Some(signer) => signer
            .sign(
                &body,
                RoleSet::of(&[Role::Enrolment]),
                std::str::from_utf8(objsig::enrol::REQUEST_NAME)
                    .context("the request name is not UTF-8")?,
            )
            .context("signing the request in the enrolment role"),
        None => Ok(body),
    }
}

/// The request svctest's image carries (`cargo xtask mkdisk --svctest`):
/// signed by `signer` in the enrolment role, it adds the one anchor of
/// `Signer::machine_local_store`, the machine local test root marked
/// `MACHINE_LOCAL`, and revokes, locks and carries nothing. Every launch
/// boots on fresh firmware variables, so each svctest boot applies it and
/// verifies the boot under the store it makes (docs/signing.md § Trust
/// Store). `None` when the identity holds no machine test root.
///
/// # Errors
/// Those of [`build`] and of `Signer::machine_local_store`.
pub fn machine_local_test(signer: &Signer) -> Result<Option<Vec<u8>>>
{
    let Some(store) = signer.machine_local_store()?
    else
    {
        return Ok(None);
    };
    let contents = Contents {
        add: vec![store],
        ..Contents::default()
    };
    build(&contents, Some(signer)).map(Some)
}

/// Whether `bytes` is a request [`machine_local_test`] made, by any identity:
/// one anchor added, marked `MACHINE_LOCAL` and labelled
/// `MACHINE_LOCAL_LABEL`, and no key id revoked, no lock and no key.
#[must_use]
pub fn is_machine_local_test(bytes: &[u8]) -> bool
{
    let body = match objsig::split(bytes)
    {
        Ok(object) => object.body(),
        Err(ParseError::Magic | ParseError::TooShort) => bytes,
        Err(_) => return false,
    };
    let Ok(request) = TrustRequest::parse(body)
    else
    {
        return false;
    };
    let mut additions = request.additions();
    let only = additions.next().filter(|_| additions.next().is_none());
    only.is_some_and(|anchor| {
        anchor.machine_local && anchor.label == super::identity::MACHINE_LOCAL_LABEL
    }) && request.revocations().is_empty()
        && request.lock().is_none()
        && request.keys().is_empty()
}

/// Whether `bytes` is a trust request: a request body, with or without a
/// signature trailer. Whether it is signed by a key the store trusts is the
/// bootloader's to decide.
#[must_use]
pub fn is_request(bytes: &[u8]) -> bool
{
    let body = match objsig::split(bytes)
    {
        Ok(object) => object.body(),
        Err(ParseError::Magic | ParseError::TooShort) => bytes,
        Err(_) => return false,
    };
    TrustRequest::parse(body).is_ok()
}

/// The key id `hex` names: `objsig::KEY_ID_LEN` bytes as lowercase or uppercase
/// hex digits, as the bootloader logs them.
///
/// # Errors
/// When `hex` is not that many hex digit pairs.
pub fn parse_key_id(hex: &str) -> Result<KeyId>
{
    super::store::parse_hex(hex).with_context(|| {
        format!(
            "the key id {hex:?} is not {} hex digits",
            2 * objsig::KEY_ID_LEN
        )
    })
}

/// Stage `request` in the sysroot's ESP, so the next pack's image carries it.
///
/// # Errors
/// When `request` is no trust request, or the file cannot be written.
pub fn stage(ctx: &BuildContext, request: &[u8]) -> Result<PathBuf>
{
    if !is_request(request)
    {
        bail!("the bytes to stage are no trust request");
    }
    let path = staged_path(ctx);
    let dir = ctx.sysroot_efi_seraph();
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    fs::write(&path, request).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

/// Remove the request staged in the sysroot's ESP, so the next pack's image
/// lacks it. An absent request is left absent.
///
/// # Errors
/// On an I/O failure other than the file's absence.
pub fn clear(ctx: &BuildContext) -> Result<()>
{
    let path = staged_path(ctx);
    match fs::remove_file(&path)
    {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", path.display())),
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::signing::testing::{scratch, signer};

    // Defect caught: a request the bootloader cannot read (unsorted or
    // duplicated lists), or a signature in another role or under another
    // name, so the bootloader asks the console for a request the identity
    // signed.
    #[test]
    fn a_built_request_parses_and_verifies_in_the_enrolment_role()
    {
        let dir = scratch("request-build");
        let signer = signer(&dir, crate::arch::Arch::X86_64);
        let store = signer.store().to_vec();
        let revoked = [
            [3u8; objsig::KEY_ID_LEN],
            [1u8; objsig::KEY_ID_LEN],
            [3u8; objsig::KEY_ID_LEN],
        ];
        let contents = Contents {
            add: vec![store.clone(), store.clone()],
            revoke: revoked.to_vec(),
            ..Contents::default()
        };
        let bare = build(&contents, None).unwrap();
        let request = TrustRequest::parse(&bare).unwrap();
        assert_eq!(request.version(), objsig::enrol::VERSION);
        assert_eq!(request.additions().count(), 1);
        assert_eq!(
            request.revocations(),
            &[[1u8; objsig::KEY_ID_LEN], [3u8; objsig::KEY_ID_LEN]]
        );
        assert!(is_request(&bare));

        let add = Contents {
            add: vec![store.clone()],
            ..Contents::default()
        };
        let sealed = build(&add, Some(&signer)).unwrap();
        assert!(is_request(&sealed));
        let trusted = TrustStore::parse(&store).unwrap();
        let expect = objsig::Expectation {
            roles: RoleSet::of(&[Role::Enrolment]),
            name: objsig::enrol::REQUEST_NAME,
            arch: objsig::Arch::X86_64,
        };
        objsig::verify(&sealed, &trusted, &expect).unwrap();
        build(&Contents::default(), None).unwrap_err();

        // A lock and keys alone make a request; a key given twice is
        // carried once, sorted.
        let keys = anchor_keys(&store, 1).unwrap();
        let lock = Lock {
            level: objsig::BuiltinLock {
                secure_boot_required: true,
                ..objsig::BuiltinLock::NONE
            },
            ..Lock::NONE
        };
        let locking = Contents {
            lock: Some(lock),
            keys: [keys.clone(), keys.clone()].concat(),
            ..Contents::default()
        };
        let bytes = build(&locking, None).unwrap();
        let request = TrustRequest::parse(&bytes).unwrap();
        assert_eq!(
            (request.lock(), request.keys()),
            (Some(lock), keys.as_slice())
        );
        assert!(!is_request(b"not a request"));
        assert!(!is_request(&store));
    }

    // Defect caught: svctest's image enrolling a root the bootloader refuses
    // (a second role outside the machine-local roles, `CERTIFY`, so the root
    // signs no statement, or `LOCAL` beside `MACHINE_LOCAL`), or a request
    // the pack takes for svctest's and clears when it is a developer's.
    #[test]
    fn the_machine_local_test_request_enrols_the_local_test_root_alone()
    {
        let dir = scratch("request-machine-local");
        let signer = signer(&dir, crate::arch::Arch::X86_64);
        let bytes = machine_local_test(&signer).unwrap().unwrap();
        assert!(is_request(&bytes) && is_machine_local_test(&bytes));
        let trusted = TrustStore::parse(signer.store()).unwrap();
        let expect = objsig::Expectation {
            roles: RoleSet::of(&[Role::Enrolment]),
            name: objsig::enrol::REQUEST_NAME,
            arch: objsig::Arch::X86_64,
        };
        objsig::verify(&bytes, &trusted, &expect).unwrap();
        let body = objsig::split(&bytes).unwrap().body().to_vec();
        let request = TrustRequest::parse(&body).unwrap();
        let anchors: Vec<_> = request.additions().collect();
        let [anchor] = anchors.as_slice()
        else
        {
            panic!("the request adds {} anchors", anchors.len());
        };
        assert_eq!(Some(anchor.key), signer.machine_local_key());
        assert!(anchor.machine_local && !anchor.local);
        assert_eq!(
            anchor.usage,
            objsig::Usage {
                roles: RoleSet::MACHINE_LOCAL,
                certify: false,
            }
        );
        // The root signs a statement's file as a root, which verifies under
        // the store the request makes.
        let statement = signer
            .sign_with_machine_local(b"statement", "/data/machine/config/index")
            .unwrap()
            .unwrap();
        let store = signer.machine_local_store().unwrap().unwrap();
        let expect = objsig::Expectation {
            roles: RoleSet::of(&[Role::MachineConfiguration]),
            name: b"/data/machine/config/index",
            arch: objsig::Arch::X86_64,
        };
        objsig::verify(&statement, &TrustStore::parse(&store).unwrap(), &expect).unwrap();

        // Another request is not svctest's: the build's store added, or the
        // same anchor beside a revocation.
        let other = Contents {
            add: vec![signer.store().to_vec()],
            ..Contents::default()
        };
        assert!(!is_machine_local_test(&build(&other, None).unwrap()));
        let revoking = Contents {
            add: vec![store],
            revoke: vec![[1u8; objsig::KEY_ID_LEN]],
            ..Contents::default()
        };
        assert!(!is_machine_local_test(&build(&revoking, None).unwrap()));
        assert!(!is_machine_local_test(b"not a request"));
    }

    // Defect caught: two stores that hold one key with different roles, flags
    // or labels, of which the request silently enrols the first named.
    #[test]
    fn an_anchor_two_stores_hold_differently_is_refused()
    {
        let key = objsig::composite::public_key(&[7; objsig::composite::SEED_LEN]);
        let store = |role: Role, local: bool, label: &'static str| {
            super::super::store::encode(
                0,
                objsig::BuiltinLock::NONE,
                &[AnchorSpec {
                    key: &key,
                    usage: objsig::Usage {
                        roles: RoleSet::of(&[role]),
                        certify: false,
                    },
                    local,
                    machine_local: false,
                    label,
                }],
                &[],
            )
            .unwrap()
        };
        let add = |other: Vec<u8>| {
            let contents = Contents {
                add: vec![store(Role::Data, false, "one"), other],
                ..Contents::default()
            };
            build(&contents, None)
        };
        add(store(Role::Data, false, "one")).unwrap();
        for other in [
            store(Role::Service, false, "one"),
            store(Role::Data, true, "one"),
            store(Role::Data, false, "two"),
        ]
        {
            let error = add(other).unwrap_err().to_string();
            assert!(
                error.contains("different usage, flags or labels"),
                "{error}"
            );
        }
    }

    // Defect caught: a key id read from the bootloader's log taken with a
    // digit lost, or with a sign read as a digit, so the request revokes
    // another key.
    #[test]
    fn a_key_id_is_its_hex_digits()
    {
        let id = parse_key_id("000102030405060708090a0b0c0d0eFF").unwrap();
        assert_eq!(id[..3], [0, 1, 2]);
        assert_eq!(id[15], 0xff);
        parse_key_id("0001").unwrap_err();
        parse_key_id("000102030405060708090a0b0c0d0eZZ").unwrap_err();
        parse_key_id("000102030405060708090a0b0c0d0e+f").unwrap_err();
    }
}
