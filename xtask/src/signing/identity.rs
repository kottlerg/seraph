// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/signing/identity.rs

//! The signing identity: the key that signs a build's objects, its
//! certificate, and the anchors it contributes to the trust store, held in a
//! directory outside the work tree (docs/signing.md § Signing).
//!
//! The directory holds:
//!
//! - `signer.seed`: the signing key's 64-byte secret, the Ed25519 seed and the
//!   ML-DSA-65 seed of its composite key, absent when an external signer holds
//!   the key;
//! - `signer.cert`: the certificates of the signing key's chain in chain
//!   order, back to back, one or two, each of version 2 or 3 (docs/signing.md
//!   § Certificate Format, Chains): the intermediate's, when the chain has
//!   one, then the signing key's; or, for a signing key that is itself a
//!   root, an anchor without `CERTIFY`, `signer.pub`, its 1,984-byte composite
//!   public key;
//! - `trust.store`: a trust store of the anchors the identity contributes.
//!
//! A generated identity's directory also holds `prefix-fixtures/`
//! ([`FIXTURE_DIR`]): the seeds and chains of the two prefix fixture keys the
//! test sets' refusal fixtures are signed with ([`FixtureKey`]); and
//! `machine-test-root/` ([`MACHINE_ROOT_DIR`]): the seed of the machine test
//! root, which no store holds and which signs the test statement's machine app
//! as the root of its trust file ([`MachineRoot`]). The machine local test
//! root, which svctest's image enrols marked `MACHINE_LOCAL` by a trust
//! request, has no file of its own: its seed is derived from the machine test
//! root's ([`MachineRoot::local`]).
//!
//! An absent or empty directory gets a local identity on first use
//! ([`generate`]): a root and an intermediate generated on the build machine,
//! the root certifying the intermediate and the intermediate the signing key,
//! and the root certifying the fixture intermediate, an app-only intermediate
//! under the prefix `test.seraph.prefixed`, which certifies the two fixture
//! keys; each seed discarded once it has certified, and a store listing that
//! root with `LOCAL`; and beside them the machine test root.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use objsig::composite::{self, PUBLIC_KEY_LEN, SEED_LEN, SIGNATURE_LEN};
use objsig::store::LABEL_LEN;
use objsig::{
    AnchorSpec, Certificate, CertificateBody, KeyId, PublicKey, RoleSet, Signature, TrustStore,
    Usage, cert, key_id,
};

use crate::error::{Context, Result, bail, ensure, err};

/// The secret seed of the signing key.
pub const SEED_FILE: &str = "signer.seed";

/// The certificates of the signing key's chain.
pub const CERT_FILE: &str = "signer.cert";

/// The public key of a signing key that is a root and carries no certificate.
pub const PUB_FILE: &str = "signer.pub";

/// The trust store of the anchors the identity contributes.
pub const STORE_FILE: &str = "trust.store";

/// The directory, inside the identity's, of the prefix fixture keys.
pub const FIXTURE_DIR: &str = "prefix-fixtures";

/// The directory, inside the identity's, of the machine test root's seed,
/// [`MACHINE_ROOT_SEED`].
pub const MACHINE_ROOT_DIR: &str = "machine-test-root";

/// The machine test root's seed file in [`MACHINE_ROOT_DIR`].
const MACHINE_ROOT_SEED: &str = "root.seed";

/// The label of a generated local root's anchor.
const LOCAL_LABEL: &str = "local build root";

/// The label of the machine local test root's anchor ([`MachineRoot::local`]).
pub const MACHINE_LOCAL_LABEL: &str = "machine local test root";

const _: () = assert!(
    MACHINE_LOCAL_LABEL.len() <= LABEL_LEN,
    "an anchor label fits its field"
);

/// The domains of the two halves of the machine local test root's seed, each
/// hashed with the machine test root's seed ([`MachineRoot::local`]).
const MACHINE_LOCAL_DOMAINS: [&[u8]; 2] = [
    b"seraph machine local test root: ed25519 seed",
    b"seraph machine local test root: ml-dsa seed",
];

const _: () = assert!(
    LOCAL_LABEL.len() <= LABEL_LEN,
    "an anchor label fits its field"
);

/// The secret of a composite key: the Ed25519 seed, then the ML-DSA-65
/// seed, 32 bytes each; overwritten when dropped.
pub struct Seed([u8; SEED_LEN]);

impl Seed
{
    /// A secret of two seeds `fill` draws, the Ed25519 seed first, each
    /// drawn on its own so neither half's key is derived from the other's.
    pub fn drawn(fill: &mut dyn FnMut(&mut [u8; 32])) -> Self
    {
        let mut seed = Self([0; SEED_LEN]);
        for half in seed.0.as_chunks_mut::<32>().0
        {
            fill(half);
        }
        seed
    }

    /// The secret's composite public key.
    pub(super) fn public_key(&self) -> PublicKey
    {
        composite::public_key(&self.0)
    }

    /// The composite signature of `message`.
    pub(super) fn sign(&self, message: &[u8]) -> Result<Signature>
    {
        composite::sign(&self.0, message).map_err(|e| err!("signing ({e:?})"))
    }
}

impl Drop for Seed
{
    fn drop(&mut self)
    {
        self.0.fill(0);
        // Keeps the overwrite of memory about to be freed from being elided.
        core::hint::black_box(&self.0);
    }
}

/// Fill `seed` from the host operating system's random source.
pub fn os_random(seed: &mut [u8; 32])
{
    use std::random::Rng as _;
    std::random::SystemRng.fill_bytes(seed);
}

/// What makes a signing key's signatures.
enum KeySource
{
    /// The seed, signed with in this process.
    Seed(Seed),
    /// A program that reads the signed bytes on its standard input and
    /// writes the composite signature to its standard output.
    External(PathBuf),
}

/// A prefix fixture key: a key of the app role alone, certified by the
/// fixture intermediate, which the identity's root certifies for the app
/// role alone under the prefix `test.seraph.prefixed`
/// (`svctest_fixtures::apps::FIXTURE_PREFIX`). The test sets' refusal
/// fixtures of a prefix are signed with them (`crate::apps::test_sets`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixtureKey
{
    /// Certified under the fixture intermediate's own prefix: it signs the
    /// control fixture, and seals whose identifier or group lies outside it.
    Inside,
    /// Certified under `test.seraph.elsewhere`
    /// (`svctest_fixtures::apps::ELSEWHERE_PREFIX`), which does not lie under
    /// its issuer's prefix, so a verifier refuses every record it makes
    /// (`Failed(PrefixNotUnder)`).
    Elsewhere,
}

impl FixtureKey
{
    /// Both keys.
    pub const ALL: [Self; 2] = [Self::Inside, Self::Elsewhere];

    /// The stem of its files in [`FIXTURE_DIR`]: `<stem>.seed` and
    /// `<stem>.cert`.
    fn stem(self) -> &'static str
    {
        match self
        {
            Self::Inside => "inside",
            Self::Elsewhere => "elsewhere",
        }
    }

    /// The prefix its certificate carries.
    pub fn prefix(self) -> &'static [u8]
    {
        match self
        {
            Self::Inside => svctest_fixtures::apps::FIXTURE_PREFIX.as_bytes(),
            Self::Elsewhere => svctest_fixtures::apps::ELSEWHERE_PREFIX.as_bytes(),
        }
    }
}

/// A loaded prefix fixture key: its seed and its chain, the fixture
/// intermediate's certificate then its own.
pub struct FixtureSigner
{
    seed: Seed,
    public: Box<PublicKey>,
    certificates: Vec<u8>,
}

impl FixtureSigner
{
    /// The key's public key.
    pub fn public_key(&self) -> &PublicKey
    {
        &self.public
    }

    /// The encoded certificates of its chain in chain order.
    pub fn certificates(&self) -> &[u8]
    {
        &self.certificates
    }

    /// Its signature of `message`. The caller verifies it, or, for a record a
    /// verifier is to refuse, does not.
    ///
    /// # Errors
    ///
    /// When the signature cannot be made.
    pub fn sign(&self, message: &[u8]) -> Result<Box<Signature>>
    {
        self.seed.sign(message).map(Box::new)
    }
}

/// The machine test root: a key no store holds and no certificate names,
/// which signs records directly as a root. The test statement's trust file
/// holds it (`crate::apps::statements`), so it counts only in a process tree
/// given that statement's roots (docs/signing.md § Scopes), and it seals the
/// statement's machine app.
pub struct MachineRoot
{
    seed: Seed,
    public: Box<PublicKey>,
}

impl MachineRoot
{
    /// The root's public key.
    pub fn public_key(&self) -> &PublicKey
    {
        &self.public
    }

    /// Its signature of `message`. The caller verifies it.
    ///
    /// # Errors
    ///
    /// When the signature cannot be made.
    pub fn sign(&self, message: &[u8]) -> Result<Box<Signature>>
    {
        self.seed.sign(message).map(Box::new)
    }

    /// The machine local test root: a key whose seed's two halves are each
    /// the first 32 bytes of the SHA-512 of one of [`MACHINE_LOCAL_DOMAINS`]
    /// and this root's seed, so every identity that holds the machine test
    /// root holds it, with no file of its own and nothing written on load.
    /// Like this root it is a test key xtask generated, which no built-in
    /// store holds: svctest's image enrols it marked `MACHINE_LOCAL` by a
    /// trust request (`crate::signing::request::machine_local_test`), and it
    /// signs the statement svctest opens under `admit local`
    /// (`crate::apps::statements`).
    #[must_use]
    pub fn local(&self) -> Self
    {
        let mut seed = Seed([0; SEED_LEN]);
        for (half, domain) in seed
            .0
            .as_chunks_mut::<32>()
            .0
            .iter_mut()
            .zip(MACHINE_LOCAL_DOMAINS)
        {
            let mut hash = crypto::Sha512::new();
            hash.update(domain);
            hash.update(&self.seed.0);
            let mut digest = hash.finalize();
            if let Some(first) = digest.first_chunk::<32>()
            {
                half.copy_from_slice(first);
            }
            digest.fill(0);
            core::hint::black_box(&digest);
        }
        let public = Box::new(seed.public_key());
        Self { seed, public }
    }
}

/// A loaded signing identity.
pub struct Identity
{
    key: KeySource,
    public: Box<PublicKey>,
    /// The encoded certificates of the signing key's chain in chain order;
    /// empty when the key is a root.
    certificates: Vec<u8>,
    /// The key id of the chain's intermediate, when it has one.
    intermediate: Option<KeyId>,
    store: Vec<u8>,
    /// The prefix fixture keys, [`FixtureKey::ALL`] in order, when the
    /// directory holds them: always in an identity xtask generated, perhaps
    /// not in one a deployer provides.
    fixtures: Option<[FixtureSigner; 2]>,
    /// The machine test root, when the directory holds it: always in an
    /// identity xtask generated, perhaps not in one a deployer provides.
    machine_root: Option<MachineRoot>,
    /// The machine local test root ([`MachineRoot::local`]), held whenever
    /// the machine test root is.
    machine_local: Option<MachineRoot>,
}

impl std::fmt::Debug for Identity
{
    /// The signing key's public key and where its signatures come from; never
    /// the seed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result
    {
        let source = match &self.key
        {
            KeySource::Seed(_) => "seed".to_owned(),
            KeySource::External(program) => program.display().to_string(),
        };
        f.debug_struct("Identity")
            .field("key_id", &super::store::hex(&objsig::key_id(&self.public)))
            .field("signer", &source)
            .finish_non_exhaustive()
    }
}

impl Identity
{
    /// Load the identity in `dir`, generating a local one with seeds from
    /// `fill` when `dir` is absent or empty and no external signer is named.
    /// With `signer`, the key is the program it names and no seed is read.
    ///
    /// # Errors
    ///
    /// When `dir` or the seed file lies inside `work_tree`; when `signer`
    /// is named and `dir` holds no identity; when a file is missing, has the
    /// wrong length, or does not parse; when the seed's public key is not the
    /// certificate's subject or `signer.pub`; on an I/O failure.
    pub fn load(
        dir: &Path,
        signer: Option<&Path>,
        work_tree: &Path,
        fill: &mut dyn FnMut(&mut [u8; 32]),
    ) -> Result<Self>
    {
        refuse_inside(dir, work_tree)?;
        if is_absent_or_empty(dir)?
        {
            if let Some(program) = signer
            {
                bail!(
                    "{} holds no signing identity, and the external signer {} needs one: its \
                     {CERT_FILE} (or {PUB_FILE}) and {STORE_FILE}",
                    dir.display(),
                    program.display()
                );
            }
            generate(dir, fill)?;
        }
        let certificates = read_optional(&dir.join(CERT_FILE))?;
        let links = certificates
            .as_deref()
            .map(chain_links)
            .transpose()
            .with_context(|| format!("reading {}", dir.join(CERT_FILE).display()))
            .with_context(|| format_hint(dir))?;
        let intermediate = links
            .as_ref()
            .filter(|links| links.len() == 2)
            .and_then(|links| links.first())
            .map(|link| key_id(link.body.subject_key));
        let public = match links.as_ref().and_then(|links| links.last())
        {
            Some(link) => Box::new(*link.body.subject_key),
            None => read_exact::<PUBLIC_KEY_LEN>(&dir.join(PUB_FILE))
                .with_context(|| {
                    format!("{} has neither {CERT_FILE} nor {PUB_FILE}", dir.display())
                })
                .with_context(|| format_hint(dir))?,
        };
        // A store file an identity generated before the built-in lock is of
        // version 2; it is read at the current version.
        let store = fs::read(dir.join(STORE_FILE))
            .map(|bytes| super::store::upgrade(&bytes).into_owned())
            .with_context(|| format!("reading {}", dir.join(STORE_FILE).display()))?;
        TrustStore::parse(&store)
            .map_err(|e| {
                err!(
                    "{}: not a trust store ({e:?})",
                    dir.join(STORE_FILE).display()
                )
            })
            .with_context(|| format_hint(dir))?;
        let key = match signer
        {
            Some(program) => KeySource::External(program.to_path_buf()),
            None => KeySource::Seed(load_seed(dir, work_tree, &public)?),
        };
        let fixtures = load_fixtures(dir, work_tree)?;
        let machine_root = load_machine_root(dir, work_tree)?;
        let machine_local = machine_root.as_ref().map(MachineRoot::local);
        Ok(Self {
            key,
            public,
            certificates: certificates.unwrap_or_default(),
            intermediate,
            store,
            fixtures,
            machine_root,
            machine_local,
        })
    }

    /// The machine test root; `None` when the directory holds none.
    pub fn machine_root(&self) -> Option<&MachineRoot>
    {
        self.machine_root.as_ref()
    }

    /// The machine local test root ([`MachineRoot::local`]); `None` when
    /// the directory holds no machine test root.
    pub fn machine_local(&self) -> Option<&MachineRoot>
    {
        self.machine_local.as_ref()
    }

    /// The prefix fixture key `key`; `None` when the directory holds no
    /// fixture keys.
    pub fn fixture(&self, key: FixtureKey) -> Option<&FixtureSigner>
    {
        let [inside, elsewhere] = self.fixtures.as_ref()?;
        Some(match key
        {
            FixtureKey::Inside => inside,
            FixtureKey::Elsewhere => elsewhere,
        })
    }

    /// The signing key's public key.
    pub fn public_key(&self) -> &PublicKey
    {
        &self.public
    }

    /// The encoded certificates of the signing key's chain in chain order,
    /// back to back; empty when the key is a root.
    pub fn certificates(&self) -> &[u8]
    {
        &self.certificates
    }

    /// The key id of the intermediate of the signing key's chain; `None`
    /// when the chain has none (a key the root certifies, or a root).
    pub fn intermediate(&self) -> Option<KeyId>
    {
        self.intermediate
    }

    /// The encoded trust store of the anchors the identity contributes.
    pub fn store(&self) -> &[u8]
    {
        &self.store
    }

    /// The signing key's signature of `message`. The caller verifies it.
    ///
    /// # Errors
    ///
    /// When the external signer cannot be run, exits unsuccessfully, or
    /// writes anything but a composite signature's length.
    pub fn sign(&self, message: &[u8]) -> Result<Box<Signature>>
    {
        match &self.key
        {
            KeySource::Seed(seed) => seed.sign(message).map(Box::new),
            KeySource::External(program) => sign_external(program, message),
        }
    }
}

/// What a failure to read the identity in `dir` adds: an identity of an
/// earlier signature format does not load.
fn format_hint(dir: &Path) -> String
{
    format!(
        "{} does not hold a signing identity of the composite signature format \
         (Ed25519 and ML-DSA-65, docs/signing.md § Signing); an identity of an earlier \
         format does not load: remove the directory to have a local one generated, or provide \
         one of this format",
        dir.display()
    )
}

/// The seed in `dir`, which is the secret key of `public`.
///
/// # Errors
///
/// When the seed file lies inside `work_tree`, cannot be read, does not hold
/// 64 bytes, or is not the secret key of `public`.
fn load_seed(dir: &Path, work_tree: &Path, public: &PublicKey) -> Result<Seed>
{
    let path = dir.join(SEED_FILE);
    // Refused before the hinted read: the hint's advice, to remove the
    // directory, is not for a good key that lies in the work tree.
    refuse_inside(&path, work_tree)?;
    let seed = read_seed(&path, work_tree).with_context(|| format_hint(dir))?;
    ensure!(
        seed.public_key() == *public,
        "{} is not the secret key of the signing key {CERT_FILE} or {PUB_FILE} names",
        path.display()
    );
    Ok(seed)
}

/// The secret key in the seed file `path`: every seed the identity holds is
/// read through here, so none is read out of the work tree.
///
/// # Errors
///
/// When `path`, its links followed, lies inside `work_tree`, cannot be read,
/// or does not hold 64 bytes.
fn read_seed(path: &Path, work_tree: &Path) -> Result<Seed>
{
    refuse_inside(path, work_tree)?;
    Ok(Seed(*read_exact::<SEED_LEN>(path)?))
}

/// The prefix fixture keys in `dir`'s [`FIXTURE_DIR`], [`FixtureKey::ALL`]
/// in order; `None` when it does not exist.
///
/// # Errors
///
/// When it, or a key's seed file, lies inside `work_tree`, or it exists and a
/// key's seed or chain is missing, does not parse, or does not match: two certificates, the key's
/// public key the second's subject and its prefix the key's.
fn load_fixtures(dir: &Path, work_tree: &Path) -> Result<Option<[FixtureSigner; 2]>>
{
    let fixtures = dir.join(FIXTURE_DIR);
    if !fixtures.exists()
    {
        return Ok(None);
    }
    refuse_inside(&fixtures, work_tree)?;
    let load = |key: FixtureKey| -> Result<FixtureSigner> {
        let seed_path = fixtures.join(format!("{}.seed", key.stem()));
        let cert_path = fixtures.join(format!("{}.cert", key.stem()));
        let seed = read_seed(&seed_path, work_tree)?;
        let certificates =
            fs::read(&cert_path).with_context(|| format!("reading {}", cert_path.display()))?;
        let links = chain_links(&certificates)
            .with_context(|| format!("reading {}", cert_path.display()))?;
        let [_, own] = links.as_slice()
        else
        {
            bail!("{}: not a chain of two certificates", cert_path.display());
        };
        let public = Box::new(*own.body.subject_key);
        ensure!(
            seed.public_key() == *public && own.body.prefix == key.prefix(),
            "{} is not the secret key {} certifies under the prefix {}",
            seed_path.display(),
            cert_path.display(),
            String::from_utf8_lossy(key.prefix())
        );
        Ok(FixtureSigner {
            seed,
            public,
            certificates,
        })
    };
    Ok(Some([
        load(FixtureKey::Inside)?,
        load(FixtureKey::Elsewhere)?,
    ]))
}

/// The machine test root in `dir`'s [`MACHINE_ROOT_DIR`]; `None` when the
/// directory is absent.
///
/// # Errors
///
/// When the directory or its seed file lies inside `work_tree`, or the seed
/// is missing or does not hold 64 bytes.
fn load_machine_root(dir: &Path, work_tree: &Path) -> Result<Option<MachineRoot>>
{
    let root = dir.join(MACHINE_ROOT_DIR);
    if !root.exists()
    {
        return Ok(None);
    }
    refuse_inside(&root, work_tree)?;
    let seed = read_seed(&root.join(MACHINE_ROOT_SEED), work_tree)?;
    let public = Box::new(seed.public_key());
    Ok(Some(MachineRoot { seed, public }))
}

/// Run the external signer `program` on `message`.
fn sign_external(program: &Path, message: &[u8]) -> Result<Box<Signature>>
{
    let mut child = Command::new(program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("running the external signer {}", program.display()))?;
    // The signer reads the whole message (the signed attributes, at most
    // 64 KiB) before it writes the signature, so writing all of one before
    // reading the other cannot fill both pipes.
    let mut stdin = child
        .stdin
        .take()
        .context("the external signer's standard input")?;
    let written = stdin.write_all(message);
    drop(stdin);
    let output = child
        .wait_with_output()
        .with_context(|| format!("waiting for the external signer {}", program.display()))?;
    written.with_context(|| format!("writing to the external signer {}", program.display()))?;
    ensure!(
        output.status.success(),
        "the external signer {} failed ({})",
        program.display(),
        output.status
    );
    Box::<Signature>::try_from(output.stdout.into_boxed_slice()).map_err(|bytes| {
        err!(
            "the external signer {} wrote {} bytes, not a {SIGNATURE_LEN}-byte composite signature",
            program.display(),
            bytes.len()
        )
    })
}

/// Fail when the canonical form of `path` lies inside the canonical
/// `work_tree`: no key file enters the tree, `target/` included.
///
/// # Errors
///
/// When it does, or when `work_tree` cannot be resolved.
pub fn refuse_inside(path: &Path, work_tree: &Path) -> Result<()>
{
    let tree = fs::canonicalize(work_tree)
        .with_context(|| format!("resolving the work tree {}", work_tree.display()))?;
    let resolved = canonical_prefix(path)?;
    ensure!(
        !resolved.starts_with(&tree),
        "{} lies inside the work tree {}: no signing key enters it (docs/signing.md \
         § Signing); set SERAPH_SIGNING_DIR to a directory outside it",
        resolved.display(),
        tree.display()
    );
    Ok(())
}

/// `path` made absolute, with its longest existing prefix canonicalized and
/// the rest appended, so a path not yet created resolves through the
/// symbolic links of the directories above it.
fn canonical_prefix(path: &Path) -> Result<PathBuf>
{
    let absolute =
        std::path::absolute(path).with_context(|| format!("resolving {}", path.display()))?;
    let mut rest = Vec::new();
    let mut existing = absolute.as_path();
    loop
    {
        if let Ok(canonical) = fs::canonicalize(existing)
        {
            return Ok(rest
                .iter()
                .rev()
                .fold(canonical, |dir, part| dir.join(part)));
        }
        let (Some(parent), Some(name)) = (existing.parent(), existing.file_name())
        else
        {
            return Ok(absolute);
        };
        rest.push(name.to_os_string());
        existing = parent;
    }
}

/// Whether `dir` does not exist or holds no entry.
fn is_absent_or_empty(dir: &Path) -> Result<bool>
{
    match fs::read_dir(dir)
    {
        Ok(mut entries) => Ok(entries.next().is_none()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e).with_context(|| format!("reading {}", dir.display())),
    }
}

/// Generate a build's local identity in `dir`, which is absent or empty,
/// with seeds from `fill`: a root, an intermediate and a signing key of every
/// role, with no prefix, and the prefix fixture keys ([`ChainSpec::BUILD`]).
///
/// The files are written in a new directory beside `dir` and moved into
/// place by one rename, so several builds that start at once end with one
/// identity: a build whose rename finds `dir` filled by another discards
/// its own.
///
/// # Errors
///
/// On an I/O failure other than losing that race.
pub fn generate(dir: &Path, fill: &mut dyn FnMut(&mut [u8; 32])) -> Result<()>
{
    generate_chain(dir, &ChainSpec::BUILD, fill)
}

/// [`generate`] with the chain `spec` grants in place of a build's: an
/// app signer's identity of a prefixed intermediate ([`ChainSpec::app`]),
/// which no build signs with, since a build signs every role.
///
/// # Errors
///
/// Those of [`generate`], and a prefix [`certify`] refuses.
pub fn generate_chain(
    dir: &Path,
    spec: &ChainSpec<'_>,
    fill: &mut dyn FnMut(&mut [u8; 32]),
) -> Result<()>
{
    let files = local_identity(spec, fill)?;
    let parent = dir
        .parent()
        .with_context(|| format!("{} has no parent directory", dir.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let name = dir
        .file_name()
        .with_context(|| format!("{} names no directory", dir.display()))?;
    let staging = parent.join(format!(
        ".{}.new-{}-{}",
        name.to_string_lossy(),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    let written = write_identity(&staging, &files).and_then(|()| place(&staging, dir));
    if staging.exists()
    {
        let _ = fs::remove_dir_all(&staging);
    }
    written
}

/// The files of a local identity: the seed, the chain's certificates, the
/// store, and, when the chain has them, the prefix fixture keys' seeds and
/// chains and the machine test root's seed.
struct LocalFiles
{
    seed: Seed,
    certificates: Vec<u8>,
    store: Vec<u8>,
    fixtures: Vec<(FixtureKey, Seed, Vec<u8>)>,
    machine_root: Option<Seed>,
}

/// What the chain of a generated local identity grants: the roles of the
/// root's anchor and of both certificates, the identifier prefix of the
/// intermediate's certificate and of the signing key's (docs/signing.md
/// § Certificate Format, Prefix), and whether the root also certifies the
/// fixture intermediate and it the prefix fixture keys ([`FixtureKey`]),
/// beside which the identity holds the machine test root ([`MachineRoot`]).
#[derive(Clone, Copy, Debug)]
pub struct ChainSpec<'a>
{
    /// The roles of the anchor and of each certificate.
    pub roles: RoleSet,
    /// The prefix of the intermediate's certificate.
    pub intermediate_prefix: &'a [u8],
    /// The prefix of the signing key's certificate.
    pub signer_prefix: &'a [u8],
    /// Whether the identity holds the prefix fixture keys and the machine
    /// test root.
    pub fixtures: bool,
}

impl ChainSpec<'static>
{
    /// A build's identity: every role, no prefix, since a certificate whose
    /// usage holds a role but app carries none, the prefix fixture keys and
    /// the machine test root.
    pub const BUILD: Self = Self {
        roles: RoleSet::ALL,
        intermediate_prefix: b"",
        signer_prefix: b"",
        fixtures: true,
    };
}

impl<'a> ChainSpec<'a>
{
    /// An app signer's identity: the app role alone, the intermediate's
    /// certificate under `intermediate_prefix` and the signing key's under
    /// `signer_prefix`. The writer does not check that the second lies under
    /// the first, so a test can write the chain a verifier refuses for it
    /// (`Failed(PrefixNotUnder)`).
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "an app signer's identity signs no object of any image yet: only the host tests \
                      write one"
        )
    )]
    pub fn app(intermediate_prefix: &'a [u8], signer_prefix: &'a [u8]) -> Self
    {
        Self {
            roles: RoleSet::of(&[objsig::Role::App]),
            intermediate_prefix,
            signer_prefix,
            fixtures: false,
        }
    }
}

/// A local root, an intermediate it certifies and a signing key the
/// intermediate certifies, as `spec` grants, from six seeds of `fill`, the
/// root's first: a three-key chain of version-3 certificates. When `spec`
/// asks for them, the root also certifies the fixture intermediate, for the
/// app role alone under [`FixtureKey::Inside`]'s prefix, and it each
/// [`FixtureKey`] for the app role alone under the key's prefix, from six
/// seeds more, and the machine test root is drawn from two seeds after them.
/// The seed of each key that certifies is dropped once it has certified.
///
/// # Errors
///
/// When a prefix of `spec` is not of the identifier's form, or is not empty
/// while `spec`'s roles hold a role but app ([`certify`]); when a
/// certificate or the store does not encode.
fn local_identity(spec: &ChainSpec<'_>, fill: &mut dyn FnMut(&mut [u8; 32])) -> Result<LocalFiles>
{
    let root = Seed::drawn(fill);
    let intermediate = Seed::drawn(fill);
    let seed = Seed::drawn(fill);
    let root_key = root.public_key();
    let intermediate_key = intermediate.public_key();
    let certificates = [
        certify(
            &root,
            &root_key,
            &intermediate_key,
            Usage {
                roles: spec.roles,
                certify: true,
            },
            spec.intermediate_prefix,
        )?,
        certify(
            &intermediate,
            &intermediate_key,
            &seed.public_key(),
            Usage {
                roles: spec.roles,
                certify: false,
            },
            spec.signer_prefix,
        )?,
    ]
    .concat();
    drop(intermediate);
    let (fixtures, machine_root) = if spec.fixtures
    {
        (
            fixture_keys(&root, &root_key, fill)?,
            Some(Seed::drawn(fill)),
        )
    }
    else
    {
        (Vec::new(), None)
    };
    drop(root);
    let anchor = AnchorSpec {
        key: &root_key,
        usage: Usage {
            roles: spec.roles,
            certify: true,
        },
        local: true,
        machine_local: false,
        label: LOCAL_LABEL,
    };
    let store = super::store::encode(
        super::SECURITY_VERSION,
        objsig::BuiltinLock::NONE,
        &[anchor],
        &[],
    )?;
    Ok(LocalFiles {
        seed,
        certificates,
        store,
        fixtures,
        machine_root,
    })
}

/// The fixture intermediate, which `root` certifies for the app role alone
/// under [`FixtureKey::Inside`]'s prefix, and each [`FixtureKey`] it
/// certifies for the app role alone under the key's prefix, from seeds of
/// `fill`: each key's seed and chain. The fixture intermediate's seed is
/// dropped once it has certified. The writer does not check that
/// [`FixtureKey::Elsewhere`]'s prefix lies under its issuer's: it is the key
/// a verifier refuses for that.
///
/// # Errors
///
/// When a certificate does not encode or cannot be signed.
fn fixture_keys(
    root: &Seed,
    root_key: &PublicKey,
    fill: &mut dyn FnMut(&mut [u8; 32]),
) -> Result<Vec<(FixtureKey, Seed, Vec<u8>)>>
{
    let app = RoleSet::of(&[objsig::Role::App]);
    let intermediate = Seed::drawn(fill);
    let intermediate_key = intermediate.public_key();
    let issued = certify(
        root,
        root_key,
        &intermediate_key,
        Usage {
            roles: app,
            certify: true,
        },
        FixtureKey::Inside.prefix(),
    )?;
    let mut keys = Vec::new();
    for key in FixtureKey::ALL
    {
        let seed = Seed::drawn(fill);
        let own = certify(
            &intermediate,
            &intermediate_key,
            &seed.public_key(),
            Usage {
                roles: app,
                certify: false,
            },
            key.prefix(),
        )?;
        keys.push((key, seed, [issued.as_slice(), own.as_slice()].concat()));
    }
    Ok(keys)
}

/// The version-3 certificate `issuer`, whose public key is `issuer_key`,
/// issues to `subject` with `usage` and `prefix`, for every security
/// version.
///
/// # Errors
///
/// When `prefix` is not empty and either is not of the identifier's form or
/// `usage` holds a role but app, which the verifiers refuse
/// (`Failed(Prefix)`, docs/signing.md § Certificate Format, Prefix); when
/// the certificate does not encode or cannot be signed.
fn certify(
    issuer: &Seed,
    issuer_key: &PublicKey,
    subject: &PublicKey,
    usage: Usage,
    prefix: &[u8],
) -> Result<Vec<u8>>
{
    if !prefix.is_empty()
    {
        let shown = String::from_utf8_lossy(prefix);
        ensure!(
            objsig::prefix::is_prefix(prefix),
            "the prefix {shown:?} is not of the identifier's form (docs/signing.md \
             § Certificate Format, Prefix)"
        );
        ensure!(
            usage.roles.is_subset(RoleSet::PREFIXED),
            "a certificate with the prefix {shown:?} holds a role but app, which every \
             verifier refuses (docs/signing.md § Certificate Format, Prefix)"
        );
    }
    let version = cert::Version::V3;
    let body = CertificateBody {
        version,
        subject_key: subject,
        issuer_key_id: key_id(issuer_key),
        serial: 1,
        usage,
        min_security_version: 0,
        max_security_version: u32::MAX,
        prefix,
    };
    let encoding = |e| err!("encoding a certificate of the local identity ({e:?})");
    let mut signed = vec![0u8; version.signed_len()];
    body.encode_signed(&mut signed).map_err(encoding)?;
    let mut certificate = vec![0u8; version.encoded_len()];
    body.encode(&issuer.sign(&signed)?, &mut certificate)
        .map_err(encoding)?;
    Ok(certificate)
}

/// Write `files` into the new directory `staging`.
fn write_identity(staging: &Path, files: &LocalFiles) -> Result<()>
{
    create_private_dir(staging)?;
    write_new(&staging.join(SEED_FILE), &files.seed.0)?;
    write_new(&staging.join(CERT_FILE), &files.certificates)?;
    write_new(&staging.join(STORE_FILE), &files.store)?;
    if !files.fixtures.is_empty()
    {
        let fixtures = staging.join(FIXTURE_DIR);
        create_private_dir(&fixtures)?;
        for (key, seed, certificates) in &files.fixtures
        {
            write_new(&fixtures.join(format!("{}.seed", key.stem())), &seed.0)?;
            write_new(&fixtures.join(format!("{}.cert", key.stem())), certificates)?;
        }
    }
    if let Some(seed) = &files.machine_root
    {
        let root = staging.join(MACHINE_ROOT_DIR);
        create_private_dir(&root)?;
        write_new(&root.join(MACHINE_ROOT_SEED), &seed.0)?;
    }
    Ok(())
}

/// Move `staging` to `dir`, which is absent or empty; leave `dir` as it
/// is when another build filled it first.
fn place(staging: &Path, dir: &Path) -> Result<()>
{
    // A rename does not replace a directory on every host; an empty one is
    // removed first, and a failure to remove it is the race below.
    if dir.exists()
    {
        let _ = fs::remove_dir(dir);
    }
    match fs::rename(staging, dir)
    {
        Ok(()) => Ok(()),
        Err(_) if !is_absent_or_empty(dir)? => Ok(()),
        Err(e) => Err(e).with_context(|| format!("moving the new identity to {}", dir.display())),
    }
}

/// Create `dir`, readable by its owner alone where the host has modes.
fn create_private_dir(dir: &Path) -> Result<()>
{
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .with_context(|| format!("creating {}", dir.display()))
}

/// Write `bytes` to the new file `path`, readable by its owner alone where
/// the host has modes.
fn write_new(path: &Path, bytes: &[u8]) -> Result<()>
{
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("writing {}", path.display()))
}

/// The bytes of `path`, `None` when it does not exist.
fn read_optional(path: &Path) -> Result<Option<Vec<u8>>>
{
    match fs::read(path)
    {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// The `N` bytes of `path`, which holds exactly `N`.
fn read_exact<const N: usize>(path: &Path) -> Result<Box<[u8; N]>>
{
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    Box::<[u8; N]>::try_from(bytes.into_boxed_slice())
        .map_err(|bytes| err!("{} holds {} bytes, not {N}", path.display(), bytes.len()))
}

/// The certificates of a chain file's bytes, in chain order: one or two
/// certificates back to back, each of version 2 or 3, its version read from
/// its domain tag (docs/signing.md § Record), as a record carries them.
///
/// # Errors
///
/// When the bytes are not one or two whole certificates of a version this
/// tree reads.
pub(super) fn chain_links(bytes: &[u8]) -> Result<Vec<Certificate<'_>>>
{
    let mut links = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty()
    {
        let version = rest
            .first_chunk::<16>()
            .and_then(cert::Version::of_domain)
            .with_context(|| {
                format!(
                    "{} bytes past certificate {}, which begin with no certificate domain tag \
                     this tree reads",
                    rest.len(),
                    links.len()
                )
            })?;
        let (one, next) = rest
            .split_at_checked(version.encoded_len())
            .with_context(|| {
                format!(
                    "{} bytes, short of a {}-byte certificate",
                    rest.len(),
                    version.encoded_len()
                )
            })?;
        links.push(Certificate::parse(one).map_err(|e| err!("not a certificate ({e:?})"))?);
        rest = next;
    }
    ensure!(
        matches!(links.len(), 1 | 2),
        "{} certificates, where a chain carries one or two (docs/signing.md § Certificate \
         Format, Chains)",
        links.len()
    );
    Ok(links)
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::signing::testing::{counter, scratch, work_tree};

    // Defect caught: the generated root's label changed without svctest's
    // expectation of it, so the session_trust phase fails on a correct
    // identity reply.
    #[test]
    fn the_generated_roots_label_is_the_one_svctest_expects()
    {
        assert_eq!(LOCAL_LABEL, svctest_fixtures::statements::BUILD_ROOT_LABEL);
    }

    /// A seed source an existing identity never calls.
    fn no_draw(_: &mut [u8; 32])
    {
        panic!("an existing identity draws no seed");
    }

    /// The names of the entries of `dir`, sorted.
    fn names(dir: &Path) -> Vec<String>
    {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    // Defect caught: a signing key no anchor of the store certifies, a root
    // not marked local, a root seed written to disk, or an identity
    // regenerated on every build, which changes the store each time.
    #[test]
    fn a_generated_identity_is_certified_by_a_local_root_and_reloads_unchanged()
    {
        let root = scratch("generate");
        let dir = root.join("keys");
        let first = Identity::load(&dir, None, &work_tree(), &mut counter(1)).unwrap();
        assert_eq!(
            names(&dir),
            [
                MACHINE_ROOT_DIR,
                FIXTURE_DIR,
                CERT_FILE,
                SEED_FILE,
                STORE_FILE
            ]
        );
        // The machine test root's seed, drawn after the fixture keys', and
        // the store holds no anchor of its key.
        let mut machine = [13u8; SEED_LEN];
        machine[32..].fill(14);
        assert_eq!(
            fs::read(dir.join(MACHINE_ROOT_DIR).join(MACHINE_ROOT_SEED)).unwrap(),
            machine
        );
        // The fixture keys' seeds and chains, and not the fixture
        // intermediate's seed.
        assert_eq!(
            names(&dir.join(FIXTURE_DIR)),
            [
                "elsewhere.cert",
                "elsewhere.seed",
                "inside.cert",
                "inside.seed"
            ]
        );

        let links = chain_links(first.certificates()).unwrap();
        let [intermediate, cert] = links.as_slice()
        else
        {
            panic!("{} certificates, not two", links.len());
        };
        assert_eq!(cert.body.subject_key, first.public_key());
        let store = TrustStore::parse(first.store()).unwrap();
        let anchors: Vec<_> = store.anchors().collect();
        assert_eq!(anchors.len(), 1);
        let anchor = anchors[0];
        assert!(anchor.local && anchor.usage.certify);
        assert_eq!(anchor.key_id, intermediate.body.issuer_key_id);
        composite::verify(anchor.key, intermediate.signed(), intermediate.signature).unwrap();
        assert_eq!(
            Some(cert.body.issuer_key_id),
            first.intermediate(),
            "the signing key's certificate is the intermediate's"
        );
        assert_eq!(
            key_id(intermediate.body.subject_key),
            cert.body.issuer_key_id
        );
        composite::verify(intermediate.body.subject_key, cert.signed(), cert.signature).unwrap();
        let signature = first.sign(b"message").unwrap();
        composite::verify(first.public_key(), b"message", &signature).unwrap();
        // The seed is the signing key's two seeds, each drawn on its own:
        // the root and the intermediate took the first four draws, and
        // neither of their seeds is written.
        let mut drawn = [5u8; SEED_LEN];
        drawn[32..].fill(6);
        assert_eq!(fs::read(dir.join(SEED_FILE)).unwrap(), drawn);

        let machine_key = first.machine_root().unwrap().public_key();
        assert!(store.anchor(&key_id(machine_key)).is_none());
        let signature = first.machine_root().unwrap().sign(b"message").unwrap();
        composite::verify(machine_key, b"message", &signature).unwrap();

        // The machine local test root is another key, which no store holds
        // and which signs as a root.
        let local_key = first.machine_local().unwrap().public_key();
        assert_ne!(local_key, machine_key);
        assert!(store.anchor(&key_id(local_key)).is_none());
        let signature = first.machine_local().unwrap().sign(b"message").unwrap();
        composite::verify(local_key, b"message", &signature).unwrap();

        let again = Identity::load(&dir, None, &work_tree(), &mut no_draw).unwrap();
        assert_eq!(again.public_key(), first.public_key());
        assert_eq!(again.store(), first.store());
        assert_eq!(again.machine_root().unwrap().public_key(), machine_key);
        // Derived again from the same seed on every load.
        assert_eq!(again.machine_local().unwrap().public_key(), local_key);
        let _ = fs::remove_dir_all(&root);
    }

    // Defect caught: a secret seed, or its directory, readable by other users
    // of the build machine.
    #[cfg(unix)]
    #[test]
    fn a_generated_seed_is_readable_by_its_owner_alone()
    {
        use std::os::unix::fs::PermissionsExt as _;
        let root = scratch("modes");
        let dir = root.join("keys");
        generate(&dir, &mut counter(1)).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join(SEED_FILE)), 0o600);
        let _ = fs::remove_dir_all(&root);
    }

    // Defect caught: two builds that start at once each writing an identity,
    // so one build's images are signed by a key the other's store lacks, or
    // a losing build leaving its files behind.
    #[test]
    fn a_generation_that_finds_the_directory_filled_keeps_the_identity_there()
    {
        let root = scratch("race");
        let dir = root.join("keys");
        generate(&dir, &mut counter(1)).unwrap();
        let first = Identity::load(&dir, None, &work_tree(), &mut no_draw).unwrap();
        generate(&dir, &mut counter(50)).unwrap();
        let kept = Identity::load(&dir, None, &work_tree(), &mut no_draw).unwrap();
        assert_eq!(kept.public_key(), first.public_key());
        assert_eq!(names(&root), ["keys"]);
        let _ = fs::remove_dir_all(&root);
    }

    // Defect caught: a key written into, or read from, the work tree, where a
    // commit or an archive of the tree would carry it.
    #[test]
    fn a_key_inside_the_work_tree_is_refused()
    {
        let root = scratch("inside");
        let tree = root.join("tree");
        fs::create_dir_all(tree.join("target")).unwrap();
        let inside = tree.join("target").join("keys");
        Identity::load(&inside, None, &tree, &mut no_draw).unwrap_err();
        assert!(!inside.exists());

        #[cfg(unix)]
        {
            // A directory reached through a link into the tree, and a seed
            // file that is a link into it.
            std::os::unix::fs::symlink(&tree, root.join("link")).unwrap();
            let linked = root.join("link").join("keys");
            Identity::load(&linked, None, &tree, &mut no_draw).unwrap_err();
            assert!(!tree.join("keys").exists());

            let dir = root.join("keys");
            generate(&dir, &mut counter(1)).unwrap();
            Identity::load(&dir, None, &tree, &mut no_draw).unwrap();
            for seed in [
                PathBuf::from(SEED_FILE),
                Path::new(FIXTURE_DIR).join(format!("{}.seed", FixtureKey::Inside.stem())),
                Path::new(FIXTURE_DIR).join(format!("{}.seed", FixtureKey::Elsewhere.stem())),
                Path::new(MACHINE_ROOT_DIR).join(MACHINE_ROOT_SEED),
            ]
            {
                let (held, moved) = (dir.join(&seed), tree.join("seed"));
                fs::rename(&held, &moved).unwrap();
                std::os::unix::fs::symlink(&moved, &held).unwrap();
                let error = match Identity::load(&dir, None, &tree, &mut no_draw)
                {
                    Ok(_) => panic!("{} read out of the work tree", seed.display()),
                    Err(error) => format!("{error:#}"),
                };
                assert!(
                    error.contains("lies inside the work tree")
                        && !error.contains("composite signature format"),
                    "{}: {error}",
                    seed.display()
                );
                fs::remove_file(&held).unwrap();
                fs::rename(&moved, &held).unwrap();
            }
            Identity::load(&dir, None, &tree, &mut no_draw).unwrap();
        }
        let _ = fs::remove_dir_all(&root);
    }

    // Defect caught: a build signing with a key the certificate does not
    // name, whose images no store accepts, or one that proceeds on a partial
    // identity.
    #[test]
    fn a_mismatched_or_incomplete_identity_is_refused()
    {
        let root = scratch("mismatch");
        let (one, two) = (root.join("one"), root.join("two"));
        generate(&one, &mut counter(1)).unwrap();
        generate(&two, &mut counter(10)).unwrap();
        fs::copy(two.join(SEED_FILE), one.join(SEED_FILE)).unwrap();
        Identity::load(&one, None, &work_tree(), &mut no_draw).unwrap_err();

        fs::remove_file(two.join(CERT_FILE)).unwrap();
        Identity::load(&two, None, &work_tree(), &mut no_draw).unwrap_err();
        fs::write(two.join(CERT_FILE), [0u8; 12]).unwrap();
        Identity::load(&two, None, &work_tree(), &mut no_draw).unwrap_err();
        let _ = fs::remove_dir_all(&root);
    }

    // Defect caught: an external signer whose input is not the message, or
    // whose output is taken for a signature when it is not one.
    #[cfg(unix)]
    #[test]
    fn an_external_signer_signs_its_standard_input_and_its_failures_are_refused()
    {
        let root = scratch("external");
        let dir = root.join("keys");
        generate(&dir, &mut counter(1)).unwrap();
        // The external signer holds the key: no seed is read.
        fs::remove_file(dir.join(SEED_FILE)).unwrap();
        // `cat` writes back what it reads: a message of a composite
        // signature's length comes back as its signature.
        let cat = Identity::load(&dir, Some(Path::new("cat")), &work_tree(), &mut no_draw).unwrap();
        let message = [7u8; SIGNATURE_LEN];
        assert_eq!(*cat.sign(&message).unwrap(), message);
        cat.sign(&[7u8; 64]).unwrap_err();
        cat.sign(b"short").unwrap_err();

        let fails =
            Identity::load(&dir, Some(Path::new("false")), &work_tree(), &mut no_draw).unwrap();
        fails.sign(&message).unwrap_err();
        let absent = Identity::load(
            &dir,
            Some(&root.join("no-such-signer")),
            &work_tree(),
            &mut no_draw,
        )
        .unwrap();
        absent.sign(&message).unwrap_err();
        let _ = fs::remove_dir_all(&root);
    }

    // Defect caught: an identity of the retired Ed25519 format (a 32-byte
    // seed, a 148-byte certificate) loaded, or refused without saying that
    // its format is the reason.
    #[test]
    fn an_identity_of_an_earlier_format_is_refused()
    {
        let root = scratch("earlier");
        let dir = root.join("keys");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(SEED_FILE), [1u8; 32]).unwrap();
        fs::write(dir.join(CERT_FILE), [2u8; 148]).unwrap();
        fs::write(dir.join(STORE_FILE), [3u8; 90]).unwrap();
        let error = Identity::load(&dir, None, &work_tree(), &mut no_draw).unwrap_err();
        assert!(
            format!("{error:#}").contains("composite signature format"),
            "{error:#}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    // Defect caught: a deployer's identity whose signing key the root
    // certifies directly, with a version-2 certificate as a build before
    // three-key chains wrote, refused although every verifier accepts its
    // records; or a chain of three certificates, or a trailing byte, loaded.
    #[test]
    fn a_chain_of_one_or_two_certificates_loads_and_a_longer_one_is_refused()
    {
        let root = scratch("two-key");
        let dir = root.join("keys");
        let issuer = Seed::drawn(&mut counter(1));
        let seed = Seed::drawn(&mut counter(3));
        let public = seed.public_key();
        let body = CertificateBody {
            version: cert::Version::V2,
            subject_key: &public,
            issuer_key_id: key_id(&issuer.public_key()),
            serial: 1,
            usage: Usage {
                roles: RoleSet::ALL,
                certify: false,
            },
            min_security_version: 0,
            max_security_version: u32::MAX,
            prefix: b"",
        };
        let mut signed = vec![0u8; cert::SIGNED_LEN_V2];
        body.encode_signed(&mut signed).unwrap();
        let mut v2 = vec![0u8; cert::LEN_V2];
        body.encode(&issuer.sign(&signed).unwrap(), &mut v2)
            .unwrap();
        generate(&dir, &mut counter(20)).unwrap();
        fs::write(dir.join(SEED_FILE), seed.0).unwrap();
        fs::write(dir.join(CERT_FILE), &v2).unwrap();
        let loaded = Identity::load(&dir, None, &work_tree(), &mut no_draw).unwrap();
        assert_eq!(*loaded.public_key(), public);
        assert_eq!(loaded.certificates(), &v2[..]);
        assert_eq!(loaded.intermediate(), None);

        for refused in [[&v2[..], &v2, &v2].concat(), [&v2[..], &[0]].concat()]
        {
            fs::write(dir.join(CERT_FILE), refused).unwrap();
            Identity::load(&dir, None, &work_tree(), &mut no_draw).unwrap_err();
        }
        let _ = fs::remove_dir_all(&root);
    }

    // Defect caught: a local identity generated beside an external signer,
    // whose seed would then sign in its place.
    #[test]
    fn an_external_signer_without_an_identity_is_refused()
    {
        let root = scratch("external-empty");
        let dir = root.join("keys");
        Identity::load(&dir, Some(Path::new("cat")), &work_tree(), &mut no_draw).unwrap_err();
        assert!(!dir.exists());
        let _ = fs::remove_dir_all(&root);
    }
}
