// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/apps/statements.rs

//! The test statement and the refusal statements
//! (`svctest_fixtures::statements`): a provisioning statement under
//! `/data/machine/config/` naming the machine set and one trust file, the
//! machine store under `/data/machine/apps/` holding the machine app the
//! trust file's root seals, and under `/system/tests/statements/` the
//! statements procmgr refuses, which svctest's `procmgr_trust` phase opens
//! (docs/signing.md § Scopes).
//!
//! The pack writes them when the sysroot installs the program the machine
//! app's program copies (`test_sets::PROGRAM_SOURCE`) and the signing
//! identity holds the machine test root (`Signer::machine_root_key`), as
//! one xtask generated always does; their install rows give them the test
//! role, so only an image holding the test features carries them.

use std::fs;
use std::path::{Path, PathBuf};

use objsig::index::{Entry, body_digest, encode_statement, encoded_len};
use objsig::store::ANCHOR_LEN;
use objsig::{AnchorSet, Expectation, PublicKey, Role, RoleSet, Scoped, TrustStore, Usage};
use svctest_fixtures::statements as fixture;

use super::test_sets::{PROGRAM_SOURCE, one_entry_app, test_install};
use super::{Layout, NoInterpreters, Row, encode_set, pack, write_store};
use crate::arch::Arch;
use crate::error::{Context, Result, ensure, err};
use crate::signing::{self, Signer};

/// The role a statement's files are signed in.
const STATEMENT_ROLE: Role = Role::MachineConfiguration;

/// The files of the test statement the pack writes under
/// [`fixture::CONFIG_DIR`], by their names in its index.
const CONFIG_FILES: [&str; 3] = ["index", fixture::SET_NAME, fixture::TRUST_NAME];

/// The install path of `name` in the test statement's directory, which every
/// statement's files are signed under, wherever they lie.
fn config_path(name: &str) -> String
{
    format!("{}/{name}", fixture::CONFIG_DIR)
}

/// The sysroot-relative path of the install path `install`, checked to
/// carry the test role.
fn sysroot_path(sysroot: &Path, install: &str) -> Result<PathBuf>
{
    test_install(install).map(|relative| sysroot.join(relative))
}

/// Whether the sysroot-relative `path` lies in the machine store.
pub fn in_machine_store(path: &Path) -> bool
{
    path.starts_with(fixture::STORE_DIR.trim_start_matches('/'))
}

/// The files under `sysroot` the test statement and the machine store
/// occupy, which the pack writes afresh and the rootfs mirror's prune keeps.
pub fn statement_files(sysroot: &Path) -> Vec<PathBuf>
{
    let mut files: Vec<PathBuf> = CONFIG_FILES
        .iter()
        .map(|name| sysroot.join(config_path(name).trim_start_matches('/')))
        .collect();
    let mut dirs = vec![sysroot.join(fixture::STORE_DIR.trim_start_matches('/'))];
    while let Some(dir) = dirs.pop()
    {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten()
        {
            let path = entry.path();
            if path.is_dir()
            {
                dirs.push(path);
            }
            else
            {
                files.push(path);
            }
        }
    }
    files
}

/// Write the test statement, the machine store and the refusal statements
/// into the sysroot at `sysroot`, signed for `arch`; returns whether they
/// were written. With no installed `program-modes`, or no machine test root
/// in the identity, whatever an earlier pack wrote is removed and nothing is
/// written.
///
/// # Errors
///
/// On an I/O failure; those of the packer, of [`Signer::sign`] and of the
/// encoders; when the machine app does not verify under the scope the
/// statement's trust file gives.
pub fn write_statements(signer: &Signer, sysroot: &Path, arch: Arch) -> Result<bool>
{
    remove_written(sysroot)?;
    let source = sysroot.join(PROGRAM_SOURCE);
    let Some(root) = signer.machine_root_key()
    else
    {
        return Ok(false);
    };
    if !source.is_file()
    {
        return Ok(false);
    }
    let program = fs::read(&source).with_context(|| format!("reading {}", source.display()))?;
    let body = signing::body_of(&program)?;
    let trust = trust_file(root, RoleSet::of(&[Role::App]))?;
    let row = machine_app(signer, sysroot, arch, body, &trust)?;
    let set = encode_set(&[row], fixture::SEQUENCE)?;
    ensure!(
        set.listings.is_empty(),
        "the machine set of one row has sub-listings, which its statement's index does not name"
    );
    let statement = Statement {
        files: vec![
            (fixture::SET_NAME, set.root.clone()),
            (fixture::TRUST_NAME, trust.to_vec()),
        ],
        index: IndexSignature::Signed,
    };
    statement.write(signer, sysroot, fixture::CONFIG_DIR)?;
    write_refusals(signer, sysroot, root)?;
    Ok(true)
}

/// Remove the files an earlier pack wrote: the test statement's, the
/// machine store and the refusal statements.
fn remove_written(sysroot: &Path) -> Result<()>
{
    for name in CONFIG_FILES
    {
        let path = sysroot.join(config_path(name).trim_start_matches('/'));
        if path.is_file()
        {
            fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
    }
    for dir in [fixture::STORE_DIR, fixture::REFUSALS_DIR]
    {
        let path = sysroot.join(dir.trim_start_matches('/'));
        if path.exists()
        {
            fs::remove_dir_all(&path).with_context(|| format!("removing {}", path.display()))?;
        }
    }
    Ok(())
}

/// The body of the trust file of the root `key` for `roles`, labelled
/// [`fixture::TRUST_LABEL`].
fn trust_file(key: &PublicKey, roles: RoleSet) -> Result<[u8; ANCHOR_LEN]>
{
    let mut out = [0u8; ANCHOR_LEN];
    objsig::encode_trust_file(
        key,
        Usage {
            roles,
            certify: false,
        },
        fixture::TRUST_LABEL,
        &mut out,
    )
    .map_err(|e| err!("encoding the test statement's trust file ({e:?})"))?;
    Ok(out)
}

/// Pack the machine app, whose program is `program`, sealed by the machine
/// test root, into the machine store, after verifying its seal under the
/// scope of `trust`, the root's trust file, beside the build's store; its
/// row.
fn machine_app(
    signer: &Signer,
    sysroot: &Path,
    arch: Arch,
    program: &[u8],
    trust: &[u8; ANCHOR_LEN],
) -> Result<Row>
{
    let spec = one_entry_app(fixture::MACHINE_APP, fixture::MACHINE_ENTRY, program);
    let packed = pack(&spec, Layout::Fit, &NoInterpreters, &|root| {
        signer
            .sign_with_machine_root(root, &spec.identifier)?
            .context("the identity holds no machine test root")
    })?;
    let store = TrustStore::parse(signer.store())
        .map_err(|e| err!("the build's trust store does not parse ({e:?})"))?;
    let roots = [*trust];
    let set = AnchorSet::parse(&roots, &store, 1)
        .map_err(|e| err!("the test statement's trust file is no set's root ({e:?})"))?;
    let expect = Expectation {
        roles: RoleSet::of(&[Role::App]),
        name: spec.identifier.as_bytes(),
        arch: signing::objsig_arch(arch),
    };
    let verified = objsig::verify(&packed.seal, &Scoped { store, set }, &expect)
        .map_err(|refusal| err!("the machine app does not verify in its scope ({refusal:?})"))?;
    let row = Row::of(&packed, objsig::enrol::pin(verified.anchor.key));
    write_store(&sysroot_path(sysroot, fixture::STORE_DIR)?, &[packed])?;
    Ok(row)
}

/// Whether a statement's index carries the build key's signature.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IndexSignature
{
    Signed,
    Unsigned,
}

/// A statement to write: its files by name, each a body the build's key
/// signs in the machine-configuration role under its install path in the
/// test statement's directory, and whether its index is signed.
struct Statement
{
    files: Vec<(&'static str, Vec<u8>)>,
    index: IndexSignature,
}

impl Statement
{
    /// Write the statement's files and its index of [`fixture::SEQUENCE`]
    /// into `dir`, an install path.
    fn write(&self, signer: &Signer, sysroot: &Path, dir: &str) -> Result<()>
    {
        let roles = RoleSet::of(&[STATEMENT_ROLE]);
        let mut files = self.files.clone();
        files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let digests: Vec<_> = files.iter().map(|(_, body)| body_digest(body)).collect();
        let entries: Vec<Entry<'_>> = files
            .iter()
            .zip(&digests)
            .map(|((name, _), digest)| Entry {
                name: name.as_bytes(),
                digest: *digest,
            })
            .collect();
        let len = encoded_len(&entries)
            .and_then(|len| len.checked_add(64))
            .context("a statement's index longer than usize")?;
        let mut index = vec![0u8; len];
        let used = encode_statement(fixture::SEQUENCE, &entries, &mut index)
            .map_err(|e| err!("encoding a statement's index ({e:?})"))?;
        index.truncate(used);
        let index = if self.index == IndexSignature::Signed
        {
            signer.sign(&index, roles, &config_path("index"))?
        }
        else
        {
            index
        };
        let mut objects = vec![("index", index)];
        for (name, body) in files
        {
            objects.push((name, signer.sign(&body, roles, &config_path(name))?));
        }
        for (name, object) in objects
        {
            let path = sysroot_path(sysroot, &format!("{dir}/{name}"))?;
            if let Some(parent) = path.parent()
            {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            fs::write(&path, object).with_context(|| format!("writing {}", path.display()))?;
        }
        Ok(())
    }
}

/// Write the refusal statements under [`fixture::REFUSALS_DIR`]:
/// [`fixture::UNSIGNED`], whose index carries no signature, and
/// [`fixture::BAD_USAGE`], whose one trust file holds the root `root` for
/// the app and data roles, written past the encoder, which refuses that usage.
fn write_refusals(signer: &Signer, sysroot: &Path, root: &PublicKey) -> Result<()>
{
    let trust = trust_file(root, RoleSet::of(&[Role::App]))?;
    let unsigned = Statement {
        files: vec![(fixture::TRUST_NAME, trust.to_vec())],
        index: IndexSignature::Unsigned,
    };
    unsigned.write(
        signer,
        sysroot,
        &format!("{}/{}", fixture::REFUSALS_DIR, fixture::UNSIGNED),
    )?;
    let mut bad = trust;
    let usage = RoleSet::of(&[Role::App, Role::Data]).bits().to_le_bytes();
    bad.get_mut(objsig::composite::PUBLIC_KEY_LEN..)
        .and_then(|rest| rest.first_chunk_mut::<4>())
        .context("an anchor holds its usage after its key")?
        .copy_from_slice(&usage);
    ensure!(
        objsig::parse_trust_file(&bad) == Err(objsig::TrustError::Usage),
        "the bad-usage trust file is not refused for its usage"
    );
    let bad_usage = Statement {
        files: vec![(fixture::BAD_USAGE_TRUST, bad.to_vec())],
        index: IndexSignature::Signed,
    };
    bad_usage.write(
        signer,
        sysroot,
        &format!("{}/{}", fixture::REFUSALS_DIR, fixture::BAD_USAGE),
    )
}
