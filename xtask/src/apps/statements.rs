// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/apps/statements.rs

//! The test statement and the refusal statements
//! (`svctest_fixtures::statements`): a provisioning statement under
//! `/data/machine/config/` naming the machine set and one trust file, the
//! machine store under `/data/machine/apps/` holding the machine app the
//! trust file's root seals; under `/system/tests/statements/` the
//! statements procmgr or sessiond refuses, which svctest's `procmgr_trust`
//! phase opens and its `session_trust` and `machine_config` phases put in
//! place of the test statement (docs/signing.md § Scopes), and two statements
//! `procmgr_trust` opens to tell two admissions apart: `local-signed/`,
//! which procmgr admits under `local`, and `build-signed/`, which it admits
//! under the build root's pin alone; the machine set signed as an
//! image set (`fixture::IMAGE_SET`), which a services-layer profile names;
//! and the owner registry beside the statement, which records the owners of
//! three of its machine profiles (`machine-owned`, `machine-server` and
//! `machine-client`) and of its space `machine-files` and holds one damaged
//! record, and which svctest's `machine_config` phase reads through sessiond.
//!
//! The pack writes them when the sysroot installs the programs the machine
//! app's programs copy (`test_sets::PROGRAM_SOURCE` and
//! `test_sets::LEADER_SOURCE`) and the signing identity holds the machine
//! test root (`Signer::machine_root_key`), as one xtask generated always
//! does ([`writes_statements`]); their install rows give them the test role,
//! so only an image holding the test features carries them.

use std::fs;
use std::path::{Path, PathBuf};

use objsig::index::{Entry, body_digest, encode_statement, encoded_len};
use objsig::store::ANCHOR_LEN;
use objsig::{AnchorSet, Expectation, PublicKey, Role, RoleSet, Scoped, TrustStore, Usage};
use svctest_fixtures::statements as fixture;

use super::test_sets::{LEADER_SOURCE, PROGRAM_SOURCE, app_with_leader, test_install};
use super::{Layout, NoInterpreters, Row, encode_set, pack, write_set, write_store};
use crate::arch::Arch;
use crate::error::{Context, Result, ensure, err};
use crate::signing::{self, Signer};

/// The role a statement's files are signed in.
const STATEMENT_ROLE: Role = Role::MachineConfiguration;

/// The files of the test statement the pack writes under
/// [`fixture::CONFIG_DIR`], by their names in its index.
const CONFIG_FILES: [&str; 3] = ["index", fixture::SET_NAME, fixture::TRUST_NAME];

/// The test statement's machine profiles, each with its body
/// (`fixture::PROFILES_DIR`).
const MACHINE_PROFILES: [(&str, &str); 6] = [
    (fixture::CEILING_PROFILE, fixture::CEILING_TEXT),
    (fixture::CLIENT_PROFILE, fixture::CLIENT_TEXT),
    (fixture::DAMAGED_PROFILE, fixture::PROFILE_TEXT),
    (fixture::OWNED_PROFILE, fixture::PROFILE_TEXT),
    (fixture::SERVER_PROFILE, fixture::SERVER_TEXT),
    (fixture::IMAGE_NAMED_PROFILE, fixture::PROFILE_TEXT),
];

/// The name in the statement's index of the machine profile `profile`'s
/// file.
fn profile_file(profile: &str) -> String
{
    format!("{}/{profile}.profile", fixture::PROFILES_DIR)
}

/// The name in the statement's index of the machine grants file of the
/// machine profile `profile`.
fn grants_file(profile: &str) -> String
{
    format!(
        "{}/{profile}{}",
        fixture::GRANTS_DIR,
        sessiond_config::GRANTS_SUFFIX
    )
}

/// The test statement's machine grants, each with its profile and body
/// (`fixture::GRANTS_DIR`).
const MACHINE_GRANTS: [(&str, &str); 1] = [(fixture::OWNED_PROFILE, fixture::OWNED_GRANTS)];

/// The names of the test statement's files in its index: [`CONFIG_FILES`],
/// each machine profile's, each machine grants file's, and its spaces file.
fn config_files() -> Vec<String>
{
    CONFIG_FILES
        .iter()
        .map(|name| (*name).to_owned())
        .chain(
            MACHINE_PROFILES
                .iter()
                .map(|(profile, _)| profile_file(profile)),
        )
        .chain(
            MACHINE_GRANTS
                .iter()
                .map(|(profile, _)| grants_file(profile)),
        )
        .chain(std::iter::once(fixture::SPACES_NAME.to_owned()))
        .collect()
}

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

/// The files under `sysroot` the test statement, the image set of the
/// machine set, the owner registry and the machine store occupy, which the
/// pack writes afresh and the rootfs mirror's prune keeps.
pub fn statement_files(sysroot: &Path) -> Vec<PathBuf>
{
    let mut files: Vec<PathBuf> = config_files()
        .iter()
        .map(|name| sysroot.join(config_path(name).trim_start_matches('/')))
        .collect();
    files.push(sysroot.join(fixture::IMAGE_SET.trim_start_matches('/')));
    files.push(sysroot.join(sessiond_owners::PATH.trim_start_matches('/')));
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

/// Whether a pack of the sysroot at `sysroot` by `signer` writes the test
/// statement ([`write_statements`]): the identity holds the machine test
/// root and the sysroot installs the programs the machine app's copy.
pub fn writes_statements(signer: &Signer, sysroot: &Path) -> bool
{
    signer.machine_root_key().is_some()
        && [PROGRAM_SOURCE, LEADER_SOURCE]
            .iter()
            .all(|source| sysroot.join(source).is_file())
}

/// Write the test statement, the machine store, the image set of the machine
/// set and the refusal statements into the sysroot at `sysroot`, signed for
/// `arch`; returns whether they were written. When [`writes_statements`]
/// does not hold, whatever an earlier pack wrote is removed and nothing is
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
    let Some(root) = signer.machine_root_key()
    else
    {
        return Ok(false);
    };
    if !writes_statements(signer, sysroot)
    {
        return Ok(false);
    }
    let mut bodies = Vec::with_capacity(2);
    for source in [PROGRAM_SOURCE, LEADER_SOURCE]
    {
        let path = sysroot.join(source);
        let object = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        bodies.push(signing::body_of(&object)?.to_vec());
    }
    let [program, leader] = bodies.as_slice()
    else
    {
        return Err(err!("the machine app's two programs were not read"));
    };
    let trust = trust_file(root, RoleSet::of(&[Role::App]))?;
    let row = machine_app(signer, sysroot, arch, (program, leader), &trust)?;
    let set = encode_set(std::slice::from_ref(&row), fixture::SEQUENCE)?;
    let older = encode_set(std::slice::from_ref(&row), fixture::OLDER_SEQUENCE)?;
    ensure!(
        set.listings.is_empty() && older.listings.is_empty(),
        "the machine set of one row has sub-listings, which its statement's index does not name"
    );
    let mut files = vec![
        (fixture::SET_NAME.to_owned(), set.root.clone()),
        (fixture::TRUST_NAME.to_owned(), trust.to_vec()),
    ];
    files.extend(
        MACHINE_PROFILES
            .iter()
            .map(|(profile, text)| (profile_file(profile), text.as_bytes().to_vec())),
    );
    files.extend(
        MACHINE_GRANTS
            .iter()
            .map(|(profile, text)| (grants_file(profile), text.as_bytes().to_vec())),
    );
    ensure!(
        fixture::SPACES_NAME == sessiond_config::STATEMENT_SPACES_NAME,
        "the test statement's spaces file is not the one the reader reads"
    );
    files.push((
        fixture::SPACES_NAME.to_owned(),
        fixture::STATEMENT_SPACES.as_bytes().to_vec(),
    ));
    let statement = Statement {
        files,
        index: IndexSignature::Signed,
        sequence: fixture::SEQUENCE,
        key: StatementKey::Build,
    };
    statement.write(signer, sysroot, fixture::CONFIG_DIR)?;
    write_set(signer, sysroot, test_install(fixture::IMAGE_SET)?, &set)?;
    write_registry(sysroot, &signer.root_pin()?)?;
    write_refusals(signer, sysroot, root, older.root)?;
    Ok(true)
}

/// Write the owner registry beside the test statement
/// (`fixture::REGISTRY_RECORDS`): a record of `fixture::OWNED_OWNER` for
/// the machine profile `fixture::OWNED_PROFILE` of a statement the root
/// pinned by `pin` verified, records of `fixture::SERVER_OWNER` and
/// `fixture::CLIENT_OWNER` for its machine profiles `fixture::SERVER_PROFILE`
/// and `fixture::CLIENT_PROFILE`, a record of `fixture::SPACE_OWNER` for that
/// statement's space `fixture::SPACE`, then a record of
/// `fixture::DAMAGED_PROFILE` whose checksum is broken.
///
/// # Errors
///
/// On an I/O failure; when the damaged record decodes.
fn write_registry(sysroot: &Path, pin: &[u8; 64]) -> Result<()>
{
    use sessiond_owners::{Key, Kind, Label, Origin, OwnerId, Record, Source, decode, encode};
    let record = |kind: Kind, profile: &str, owner: [u8; 16]| -> Result<_> {
        let label = Label::new(profile.as_bytes())
            .with_context(|| format!("{profile} is no owner registry label"))?;
        Ok(encode(&Record {
            owner: OwnerId::from_bytes(owner),
            key: Key {
                kind,
                label,
                source: Source {
                    origin: Origin::Machine,
                    pin: *pin,
                },
            },
        }))
    };
    let owned = record(
        Kind::MachineProfile,
        fixture::OWNED_PROFILE,
        fixture::OWNED_OWNER,
    )?;
    let server = record(
        Kind::MachineProfile,
        fixture::SERVER_PROFILE,
        fixture::SERVER_OWNER,
    )?;
    let client = record(
        Kind::MachineProfile,
        fixture::CLIENT_PROFILE,
        fixture::CLIENT_OWNER,
    )?;
    let space = record(Kind::Space, fixture::SPACE, fixture::SPACE_OWNER)?;
    let mut damaged = record(Kind::MachineProfile, fixture::DAMAGED_PROFILE, [0x5a; 16])?;
    let last = damaged
        .last_mut()
        .context("an owner registry record has no bytes")?;
    *last ^= 0xff;
    ensure!(
        decode(&damaged).is_err(),
        "the damaged owner registry record decodes"
    );
    let path = sysroot_path(sysroot, sessiond_owners::PATH)?;
    if let Some(parent) = path.parent()
    {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let file = [owned, server, client, space, damaged].concat();
    ensure!(
        file.len() == fixture::REGISTRY_RECORDS * sessiond_owners::RECORD_SIZE,
        "the owner registry holds other than its records"
    );
    fs::write(&path, file).with_context(|| format!("writing {}", path.display()))
}

/// Remove the files an earlier pack wrote: the test statement's, the image
/// set, the owner registry, the machine store and the refusal statements.
fn remove_written(sysroot: &Path) -> Result<()>
{
    let mut files: Vec<PathBuf> = config_files()
        .iter()
        .map(|name| sysroot.join(config_path(name).trim_start_matches('/')))
        .collect();
    files.push(sysroot.join(fixture::IMAGE_SET.trim_start_matches('/')));
    files.push(sysroot.join(sessiond_owners::PATH.trim_start_matches('/')));
    for path in files
    {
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

/// Pack the machine app, whose entry's program is `program` and whose
/// hidden leader entry's is `leader`, sealed by the machine test root, into
/// the machine store, after verifying its seal under the scope of `trust`,
/// the root's trust file, beside the build's store; its row.
fn machine_app(
    signer: &Signer,
    sysroot: &Path,
    arch: Arch,
    (program, leader): (&[u8], &[u8]),
    trust: &[u8; ANCHOR_LEN],
) -> Result<Row>
{
    let spec = app_with_leader(
        fixture::MACHINE_APP,
        (fixture::MACHINE_ENTRY, program),
        (fixture::MACHINE_LEADER_ENTRY, leader),
    );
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

/// Whether a statement's index carries its key's signature, and in which
/// role.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IndexSignature
{
    /// In the machine-configuration role.
    Signed,
    /// By the build's key in the configuration role, which procmgr refuses
    /// for an index.
    WrongRole,
    /// By the build's key in the boot-configuration role, which procmgr
    /// refuses for an index.
    BootRole,
    Unsigned,
}

/// The key that signs a statement's files and its index.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StatementKey
{
    /// The build's signing key, which the build's root certifies.
    Build,
    /// The machine local test root, as a root (`Signer::sign_with_machine_local`).
    MachineLocal,
}

/// A statement to write: its files by name, each a body its key signs in the
/// machine-configuration role under its install path in the test statement's
/// directory, whether its index is signed, its index's `sequence`, and its
/// key.
struct Statement
{
    files: Vec<(String, Vec<u8>)>,
    index: IndexSignature,
    sequence: u64,
    key: StatementKey,
}

impl Statement
{
    /// Write the statement's files and its index into `dir`, an install
    /// path.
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
        let used = encode_statement(self.sequence, &entries, &mut index)
            .map_err(|e| err!("encoding a statement's index ({e:?})"))?;
        index.truncate(used);
        let sign = |body: &[u8], name: &str| match self.key
        {
            StatementKey::Build => signer.sign(body, roles, name),
            StatementKey::MachineLocal => signer
                .sign_with_machine_local(body, name)?
                .context("the identity holds no machine local test root"),
        };
        let index_path = config_path("index");
        let index = match self.index
        {
            IndexSignature::Signed => sign(&index, &index_path)?,
            IndexSignature::WrongRole =>
            {
                signer.sign(&index, RoleSet::of(&[Role::Configuration]), &index_path)?
            }
            IndexSignature::BootRole =>
            {
                signer.sign(&index, RoleSet::of(&[Role::BootConfiguration]), &index_path)?
            }
            IndexSignature::Unsigned => index,
        };
        let mut objects = vec![("index".to_owned(), index)];
        for (name, body) in files
        {
            let object = sign(&body, &config_path(&name))?;
            objects.push((name, object));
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
/// [`fixture::UNSIGNED`], whose index carries no signature;
/// [`fixture::WRONG_ROLE`], whose index is signed in the configuration
/// role; [`fixture::BOOT_ROLE`], whose index is signed in the
/// boot-configuration role; [`fixture::LOCAL_SIGNED`], whose index and one
/// file, [`fixture::LOCAL_PIN_NAME`], the machine local test root signs, and
/// [`fixture::BUILD_SIGNED`], the same statement signed by the build's key;
/// [`fixture::OLDER`], the test statement of
/// [`fixture::OLDER_SEQUENCE`], whose machine set is `older_set`; and
/// [`fixture::BAD_USAGE`], whose one file, its trust file, holds the root
/// `root` for the app and data roles, written past the encoder, which
/// refuses that usage.
fn write_refusals(
    signer: &Signer,
    sysroot: &Path,
    root: &PublicKey,
    older_set: Vec<u8>,
) -> Result<()>
{
    let trust = trust_file(root, RoleSet::of(&[Role::App]))?;
    let older = Statement {
        files: vec![
            (fixture::SET_NAME.to_owned(), older_set),
            (fixture::TRUST_NAME.to_owned(), trust.to_vec()),
        ],
        index: IndexSignature::Signed,
        sequence: fixture::OLDER_SEQUENCE,
        key: StatementKey::Build,
    };
    older.write(
        signer,
        sysroot,
        &format!("{}/{}", fixture::REFUSALS_DIR, fixture::OLDER),
    )?;
    for (name, index) in [
        (fixture::UNSIGNED, IndexSignature::Unsigned),
        (fixture::WRONG_ROLE, IndexSignature::WrongRole),
        (fixture::BOOT_ROLE, IndexSignature::BootRole),
    ]
    {
        let statement = Statement {
            files: vec![(fixture::TRUST_NAME.to_owned(), trust.to_vec())],
            index,
            sequence: fixture::SEQUENCE,
            key: StatementKey::Build,
        };
        statement.write(
            signer,
            sysroot,
            &format!("{}/{name}", fixture::REFUSALS_DIR),
        )?;
    }
    let local = signer
        .machine_local_key()
        .context("the identity holds the machine test root and no machine local test root")?;
    let pin = format!("{}\n", signing::store::hex(&objsig::enrol::pin(local)));
    for (name, key) in [
        (fixture::LOCAL_SIGNED, StatementKey::MachineLocal),
        (fixture::BUILD_SIGNED, StatementKey::Build),
    ]
    {
        let statement = Statement {
            files: vec![(fixture::LOCAL_PIN_NAME.to_owned(), pin.as_bytes().to_vec())],
            index: IndexSignature::Signed,
            sequence: fixture::SEQUENCE,
            key,
        };
        statement.write(
            signer,
            sysroot,
            &format!("{}/{name}", fixture::REFUSALS_DIR),
        )?;
    }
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
        files: vec![(fixture::TRUST_NAME.to_owned(), bad.to_vec())],
        index: IndexSignature::Signed,
        sequence: fixture::SEQUENCE,
        key: StatementKey::Build,
    };
    bad_usage.write(
        signer,
        sysroot,
        &format!("{}/{}", fixture::REFUSALS_DIR, fixture::BAD_USAGE),
    )
}
