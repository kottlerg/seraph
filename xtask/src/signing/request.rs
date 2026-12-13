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
/// unsigned when it is `None`. An anchor two stores hold is added once, a
/// key id named twice revoked once, and a key given twice carried once.
///
/// # Errors
/// When a store does not parse, the request is empty or past a bound, or the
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
    anchors.dedup_by_key(|anchor| objsig::key_id(anchor.key));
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

/// Whether `bytes` is a trust request: a body that opens with the request's
/// magic, with or without a signature trailer. Whether the rest parses, and
/// whether it is signed by a key the store trusts, is the bootloader's to
/// decide, so a request it refuses can be staged for a boot that shows the
/// refusal.
#[must_use]
pub fn is_request(bytes: &[u8]) -> bool
{
    let body = match objsig::split(bytes)
    {
        Ok(object) => object.body(),
        Err(ParseError::Magic | ParseError::TooShort) => bytes,
        Err(_) => return false,
    };
    body.starts_with(&objsig::enrol::REQUEST_MAGIC)
}

/// The key id `hex` names: `objsig::KEY_ID_LEN` bytes as lowercase or uppercase
/// hex digits, as the bootloader logs them.
///
/// # Errors
/// When `hex` is not that many hex digit pairs.
pub fn parse_key_id(hex: &str) -> Result<KeyId>
{
    let mut id = [0u8; objsig::KEY_ID_LEN];
    let digits = objsig::KEY_ID_LEN.saturating_mul(2);
    ensure!(
        hex.len() == digits && hex.is_ascii(),
        "the key id {hex:?} is not {digits} hex digits"
    );
    for (byte, pair) in id.iter_mut().zip(hex.as_bytes().chunks(2))
    {
        let pair = std::str::from_utf8(pair).context("a key id that is not ASCII")?;
        *byte = u8::from_str_radix(pair, 16)
            .map_err(|_| err!("the key id {hex:?} holds a character that is no hex digit"))?;
    }
    Ok(id)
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

    // Defect caught: staging, and the image check, judging a request by
    // whether it parses, so a request the bootloader must refuse (an anchor
    // marked both `LOCAL` and `MACHINE_LOCAL`) cannot reach a boot.
    #[test]
    fn a_request_that_does_not_parse_is_still_a_request()
    {
        let dir = scratch("request-unparsed");
        let signer = signer(&dir, crate::arch::Arch::X86_64);
        let contents = Contents {
            add: vec![signer.store().to_vec()],
            ..Contents::default()
        };
        let mut cut = build(&contents, None).unwrap();
        cut.pop();
        TrustRequest::parse(&cut).unwrap_err();
        assert!(is_request(&cut));
    }

    // Defect caught: a key id read from the bootloader's log taken with a
    // digit lost, so the request revokes another key.
    #[test]
    fn a_key_id_is_its_hex_digits()
    {
        let id = parse_key_id("000102030405060708090a0b0c0d0eFF").unwrap();
        assert_eq!(id[..3], [0, 1, 2]);
        assert_eq!(id[15], 0xff);
        parse_key_id("0001").unwrap_err();
        parse_key_id("000102030405060708090a0b0c0d0eZZ").unwrap_err();
    }
}
