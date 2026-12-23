// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/apps/mod.rs

//! App packing (docs/application-model.md § Apps, § Stores and sets;
//! docs/signing.md § Seals and Sets): the packer, which seals an app's files
//! and manifest and refuses an app no reader would admit; the store, a
//! directory of apps by seal hash; and the set, a signed listing of a store's
//! apps by identifier.
//!
//! Every pack writes the image store, `/system/apps/`, and the image set,
//! `/system/config/apps.set`, of the base apps ([`pack_image`], [`base`]), and
//! the test sets under
//! `/system/tests/apps/` with their stores and refusal fixtures
//! ([`test_sets`]), and the test statement with the machine store and the
//! refusal statements ([`statements`]). A seal is signed in the app role under its identifier,
//! and a set in the configuration role under its install path
//! (docs/signing.md § Signing).

pub mod base;
pub mod check;
mod manifest;
pub mod statements;
pub mod test_sets;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use objsig::app::{
    self, Callers, ContentsSpec, Digest, Entry, Interpreter, Line, LineRole, Presents, Reference,
    RowSpec, Seal, SealSpec, SetSpec, ident, store,
};
use objsig::enrol::Pin;
use objsig::{EncodeError, Role, RoleSet};

use crate::error::{Context, Result, bail, ensure, err};
use crate::signing::Signer;

/// The `sequence` of the image set and of each test set under
/// `/system/tests/apps/`: the rollback floor of their apps within one boot
/// (docs/application-model.md § Stores and sets). The test statement's
/// machine set, and the image set written from it, carry
/// `svctest_fixtures::statements::SEQUENCE`, and the older statement's
/// `OLDER_SEQUENCE` ([`statements`]).
pub const APP_SET_SEQUENCE: u64 = 1;

/// The image store, relative to the sysroot.
pub const IMAGE_STORE: &str = "system/apps";

/// The image set, relative to the sysroot.
pub const IMAGE_SET: &str = "system/config/apps.set";

/// Whether the sysroot-relative `path` lies in a store, the image's or a
/// test set's, whose files the packer writes and the seals list: no other
/// signing touches them.
pub fn in_store(path: &Path) -> bool
{
    path.starts_with(IMAGE_STORE)
        || test_sets::in_test_store(path)
        || statements::in_machine_store(path)
}

/// Pack every app of a pack of `arch` into the sysroot at `sysroot`, signed
/// by `signer`: the image store and set ([`pack_image`]), the test sets
/// ([`test_sets::pack_test_sets`]) and the test statement
/// ([`statements::write_statements`]).
///
/// # Errors
///
/// Those of [`pack_image`], [`test_sets::pack_test_sets`] and
/// [`statements::write_statements`].
pub fn pack_sysroot(signer: &Signer, sysroot: &Path, arch: crate::arch::Arch) -> Result<()>
{
    pack_image(signer, sysroot)?;
    test_sets::pack_test_sets(signer, sysroot, arch)?;
    statements::write_statements(signer, sysroot, arch)?;
    Ok(())
}

/// An app to pack: its seal's fields and its files, the manifest among them
/// at [`store::MANIFEST`].
#[derive(Clone, Debug)]
pub struct AppSpec
{
    /// The identifier, which the seal is signed under.
    pub identifier: String,
    /// The version.
    pub version: String,
    /// The `library` mark.
    pub library: bool,
    /// The groups.
    pub groups: Vec<String>,
    /// The entries.
    pub entries: Vec<EntrySpec>,
    /// The files, each a line of the seal.
    pub files: Vec<FileSpec>,
}

/// An entry of an [`AppSpec`].
#[derive(Clone, Debug)]
pub struct EntrySpec
{
    /// The entry's name.
    pub name: String,
    /// The path of its executable, a program-role file of the app.
    pub exec: String,
    /// How it meets a person.
    pub presents: Presents,
    /// Who may launch it.
    pub callers: Callers,
    /// The `hidden` mark.
    pub hidden: bool,
    /// The `interpreter` mark.
    pub interpreter: bool,
    /// The `runs-unsealed` mark, which the seal alone states.
    pub runs_unsealed: bool,
    /// For an interpreted entry, its interpreter.
    pub interpreted: Option<Triple>,
}

/// An interpreter as an interpreted entry names it: (root pin, identifier,
/// entry).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Triple
{
    /// The pin of the interpreter's root.
    pub pin: Pin,
    /// The interpreter's identifier.
    pub identifier: String,
    /// The interpreter's entry.
    pub entry: String,
}

/// A file of an [`AppSpec`].
#[derive(Clone, Debug)]
pub struct FileSpec
{
    /// Its path relative to the app's directory.
    pub path: String,
    /// The role its line carries, program or data
    /// (docs/signing.md § Signed Attributes).
    pub role: Role,
    /// Its bytes.
    pub bytes: Vec<u8>,
}

/// Where a seal's lines go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout
{
    /// Inline when the root holds them, in sub-listings otherwise.
    Fit,
    /// In sub-listings, however few: the form a refusal fixture of a
    /// sub-listing needs.
    Listings,
}

/// A sealed app, unsigned: the seal's root and sub-listings.
#[derive(Clone, Debug)]
pub struct Sealed
{
    /// The seal's root, the body of the signed seal.
    pub root: Vec<u8>,
    /// The sub-listings, in the order of the root's references.
    pub listings: Vec<Vec<u8>>,
}

impl Sealed
{
    /// The seal hash: the SHA-512 of the seal's body.
    pub fn hash(&self) -> Digest
    {
        crypto::sha512(&self.root)
    }
}

/// A packed app: what its store directory holds and what a set's row says
/// of it.
#[derive(Clone, Debug)]
pub struct Packed
{
    /// Its identifier.
    pub identifier: String,
    /// The seal, signed.
    pub seal: Vec<u8>,
    /// The seal hash.
    pub hash: Digest,
    /// The sub-listings, in the order of the root's references.
    pub listings: Vec<Vec<u8>>,
    /// The files at their seal paths.
    pub files: Vec<(String, Vec<u8>)>,
    /// The tree files of its files over one block, each at its path in the
    /// app's directory, `seal.tree/<root>` (`objsig::app::store::TREES`),
    /// one for each tree root, since files of one content share it.
    pub trees: Vec<(String, Vec<u8>)>,
    /// The command names of its unhidden `terminal` and `none` entries.
    pub commands: Vec<Vec<u8>>,
    /// Whether it has an unhidden `display` entry.
    pub display: bool,
}

/// What the packer knows of the interpreters an interpreted entry may name:
/// the apps of the set being written, each with the pin of its row.
pub trait Interpreters
{
    /// Whether the set names the app `identifier` under `pin`, and its seal
    /// marks the entry `entry` `interpreter`.
    ///
    /// # Errors
    ///
    /// Naming what the set or the seal lacks.
    fn admit(&self, triple: &Triple) -> Result<()>;
}

/// A line of a seal, owned.
struct OwnedLine
{
    path: String,
    role: LineRole,
    length: u64,
    digest: Digest,
    tree: Option<Digest>,
}

impl OwnedLine
{
    fn line(&self) -> Line<'_>
    {
        Line {
            path: self.path.as_bytes(),
            role: self.role,
            length: self.length,
            digest: &self.digest,
            tree: self.tree.as_ref(),
        }
    }
}

/// The line of `file`, its length, SHA-512 and, for a file over one
/// block, its hash tree's root computed from its bytes.
///
/// # Errors
///
/// When its role is neither program nor data, its path is not of the seal's
/// path form or is a name the app's directory holds beside its files
/// ([`store::is_reserved`]), or it is longer than a `u64` holds.
fn line_of(file: &FileSpec) -> Result<OwnedLine>
{
    let role = if file.role == Role::Program
    {
        LineRole::Program
    }
    else if file.role == Role::Data
    {
        LineRole::Data
    }
    else
    {
        bail!(
            "{}: a line in the {:?} role, and a seal lists program and data files alone \
             (docs/signing.md § Seals and Sets)",
            file.path,
            file.role
        );
    };
    ensure!(
        ident::is_path(file.path.as_bytes()),
        "{}: not a path of the seal's form (docs/signing.md § Seals and Sets, Name forms)",
        file.path
    );
    ensure!(
        !store::is_reserved(file.path.as_bytes()),
        "{}: a name the app's directory holds beside its files (the seal and its sub-listings)",
        file.path
    );
    let length = u64::try_from(file.bytes.len()).context("a file longer than u64")?;
    let tree = if Line::has_tree(length)
    {
        Some(
            app::tree::tree_root(&file.bytes)
                .map_err(|e| err!("{}: its hash tree ({e:?})", file.path))?,
        )
    }
    else
    {
        None
    };
    Ok(OwnedLine {
        path: file.path.clone(),
        role,
        length,
        digest: crypto::sha512(&file.bytes),
        tree,
    })
}

/// Whether the packer checks an app's manifest against its seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ManifestCheck
{
    /// The manifest must decode and agree with the seal.
    Agree,
    /// No check: the test-only path of the fixture whose manifest disagrees.
    None,
}

/// Seal `spec` with its lines as `layout` says, refusing what no reader would
/// admit: a line in a role other than program or data, a path not of the seal's
/// form or reserved, two lines of one path under the key order, no manifest,
/// an entry whose executable is not a program line, an interpreted entry
/// `interpreters` does not admit, and a manifest that does not decode or
/// disagrees with the seal ([`manifest::agree`]).
///
/// # Errors
///
/// Each of those refusals, and a root or sub-listing that does not encode.
pub fn seal(spec: &AppSpec, layout: Layout, interpreters: &dyn Interpreters) -> Result<Sealed>
{
    seal_as(spec, layout, interpreters, ManifestCheck::Agree)
}

/// [`seal`], which checks the manifest against the seal only under [`ManifestCheck::Agree`]:
/// the test-only path of a fixture whose manifest disagrees ([`pack_unagreed`]).
///
/// # Errors
///
/// Those of [`seal`], the manifest's decoding and agreement only under [`ManifestCheck::Agree`].
fn seal_as(
    spec: &AppSpec,
    layout: Layout,
    interpreters: &dyn Interpreters,
    manifest_check: ManifestCheck,
) -> Result<Sealed>
{
    let id = &spec.identifier;
    let mut lines = spec
        .files
        .iter()
        .map(line_of)
        .collect::<Result<Vec<_>>>()
        .with_context(|| format!("sealing {id}"))?;
    lines.sort_by(|a, b| ident::key_cmp(a.path.as_bytes(), b.path.as_bytes()));
    if let Some(pair) = lines.windows(2).find(|pair| match pair
    {
        [a, b] => ident::key_cmp(a.path.as_bytes(), b.path.as_bytes()).is_eq(),
        _ => false,
    })
    {
        let path = pair.first().map_or("", |line| line.path.as_str());
        bail!("sealing {id}: two lines name {path}, under the seal's key order");
    }
    let manifest = spec
        .files
        .iter()
        .find(|file| file.path == store::MANIFEST && file.role == Role::Data)
        .with_context(|| {
            format!(
                "sealing {id}: no data line at {}, the manifest",
                store::MANIFEST
            )
        })?;
    for entry in &spec.entries
    {
        let line = lines.iter().find(|line| line.path == entry.exec);
        ensure!(
            line.is_some_and(|line| line.role == LineRole::Program),
            "sealing {id}: entry {}'s executable {} is not a program line",
            entry.name,
            entry.exec
        );
        if let Some(triple) = &entry.interpreted
        {
            interpreters
                .admit(triple)
                .with_context(|| format!("sealing {id}: entry {}'s interpreter", entry.name))?;
        }
    }
    let sealed = encode_seal(spec, &lines, layout).with_context(|| format!("sealing {id}"))?;
    let parsed = Seal::parse(&sealed.root).map_err(|e| err!("sealing {id}: the root ({e:?})"))?;
    if manifest_check == ManifestCheck::Agree
    {
        manifest::agree(&manifest.bytes, &parsed).with_context(|| format!("sealing {id}"))?;
    }
    Ok(sealed)
}

/// The entries of `spec`, ascending by name, borrowing it.
fn entries(spec: &AppSpec) -> Vec<Entry<'_>>
{
    let mut entries: Vec<Entry<'_>> = spec
        .entries
        .iter()
        .map(|entry| Entry {
            name: entry.name.as_bytes(),
            exec: entry.exec.as_bytes(),
            presents: entry.presents,
            callers: entry.callers,
            hidden: entry.hidden,
            runs_unsealed: entry.runs_unsealed,
            interpreter: entry.interpreter,
            interpreted: entry.interpreted.as_ref().map(|triple| Interpreter {
                pin: &triple.pin,
                identifier: triple.identifier.as_bytes(),
                entry: triple.entry.as_bytes(),
            }),
        })
        .collect();
    entries.sort_by(|a, b| ident::key_cmp(a.name, b.name));
    entries
}

/// The root and sub-listings of the seal of `spec` with `lines`, ascending.
///
/// # Errors
///
/// When the root or a sub-listing does not encode.
fn encode_seal(spec: &AppSpec, lines: &[OwnedLine], layout: Layout) -> Result<Sealed>
{
    let lines: Vec<Line<'_>> = lines.iter().map(OwnedLine::line).collect();
    let mut groups: Vec<&[u8]> = spec.groups.iter().map(String::as_bytes).collect();
    groups.sort_by(|a, b| ident::key_cmp(a, b));
    let entries = entries(spec);
    let root = |contents| {
        let seal = SealSpec {
            library: spec.library,
            identifier: spec.identifier.as_bytes(),
            version: spec.version.as_bytes(),
            groups: &groups,
            entries: &entries,
            contents,
        };
        encode_into(app::ROOT_MAX, |out| app::seal::encode_root(&seal, out))
    };
    if layout == Layout::Fit
    {
        match root(ContentsSpec::Inline(&lines))
        {
            Ok(root) =>
            {
                return Ok(Sealed {
                    root,
                    listings: Vec::new(),
                });
            }
            Err(EncodeError::BufferTooSmall) =>
            {}
            Err(e) => bail!("the root does not encode ({e:?})"),
        }
    }
    let listings = split(
        &lines,
        app::seal::listing_fit,
        app::seal::encode_listing,
        |line| line.path,
    )?;
    let digests: Vec<Digest> = listings
        .iter()
        .map(|(bytes, _)| crypto::sha512(bytes))
        .collect();
    let references = references(&listings, &digests)?;
    let root = root(ContentsSpec::Listings(&references)).map_err(|e| {
        err!(
            "the root of {} sub-listings does not encode ({e:?})",
            references.len()
        )
    })?;
    Ok(Sealed {
        root,
        listings: listings.into_iter().map(|(bytes, _)| bytes).collect(),
    })
}

/// The bytes `encode` writes into a buffer of `max` bytes.
fn encode_into(
    max: usize,
    encode: impl FnOnce(&mut [u8]) -> core::result::Result<usize, EncodeError>,
) -> core::result::Result<Vec<u8>, EncodeError>
{
    let mut out = vec![0u8; max];
    let len = encode(&mut out)?;
    out.truncate(len);
    Ok(out)
}

/// `items`, ascending, split greedily into sub-listings: each sub-listing's
/// bytes with the first key it holds.
///
/// # Errors
///
/// When an item fits no sub-listing, a sub-listing does not encode, or the
/// items need more than [`app::MAX_LISTINGS`].
fn split<'k, T>(
    items: &'k [T],
    fit: fn(&[T]) -> usize,
    encode: fn(&[T], &mut [u8]) -> core::result::Result<usize, EncodeError>,
    key: fn(&T) -> &'k [u8],
) -> Result<Vec<(Vec<u8>, &'k [u8])>>
{
    let mut listings = Vec::new();
    let mut rest = items;
    while let Some(first) = rest.first()
    {
        let count = fit(rest);
        ensure!(
            count > 0,
            "{} fits no sub-listing",
            String::from_utf8_lossy(key(first))
        );
        let (head, tail) = rest.split_at(count.min(rest.len()));
        let bytes = encode_into(app::LISTING_MAX, |out| encode(head, out))
            .map_err(|e| err!("a sub-listing does not encode ({e:?})"))?;
        listings.push((bytes, key(first)));
        rest = tail;
    }
    ensure!(
        listings.len() <= app::MAX_LISTINGS,
        "{} sub-listings, past the {} a root references",
        listings.len(),
        app::MAX_LISTINGS
    );
    Ok(listings)
}

/// The references to `listings`, whose SHA-512s are `digests`.
///
/// # Errors
///
/// When a sub-listing is longer than a `u32` holds.
fn references<'a>(
    listings: &[(Vec<u8>, &'a [u8])],
    digests: &'a [Digest],
) -> Result<Vec<Reference<'a>>>
{
    listings
        .iter()
        .zip(digests)
        .map(|((bytes, first), digest)| {
            Ok(Reference {
                first,
                len: u32::try_from(bytes.len()).context("a sub-listing longer than u32")?,
                digest,
            })
        })
        .collect()
}

/// `spec` packed: sealed as `layout` says, the seal signed by `sign`, with
/// the listing a set's row carries.
///
/// # Errors
///
/// Those of [`seal`] and `sign`.
pub fn pack(
    spec: &AppSpec,
    layout: Layout,
    interpreters: &dyn Interpreters,
    sign: &dyn Fn(&[u8]) -> Result<Vec<u8>>,
) -> Result<Packed>
{
    pack_as(spec, layout, interpreters, sign, ManifestCheck::Agree)
}

/// [`pack`] with the seal's layout `Fit` and no check that the manifest
/// decodes or agrees with the seal: the test-only path of the fixture whose
/// manifest disagrees (`test_sets::DISAGREEING_APP`), which no other app takes.
///
/// # Errors
///
/// Those of [`pack`] but the manifest's.
fn pack_unagreed(
    spec: &AppSpec,
    interpreters: &dyn Interpreters,
    sign: &dyn Fn(&[u8]) -> Result<Vec<u8>>,
) -> Result<Packed>
{
    pack_as(spec, Layout::Fit, interpreters, sign, ManifestCheck::None)
}

/// [`pack`], checking the manifest against the seal as `manifest_check` says.
///
/// # Errors
///
/// Those of [`pack`].
fn pack_as(
    spec: &AppSpec,
    layout: Layout,
    interpreters: &dyn Interpreters,
    sign: &dyn Fn(&[u8]) -> Result<Vec<u8>>,
    manifest_check: ManifestCheck,
) -> Result<Packed>
{
    let sealed = match manifest_check
    {
        ManifestCheck::Agree => seal(spec, layout, interpreters)?,
        ManifestCheck::None => seal_as(spec, layout, interpreters, ManifestCheck::None)?,
    };
    let signed = sign(&sealed.root).with_context(|| format!("signing {}", spec.identifier))?;
    let parsed =
        Seal::parse(&sealed.root).map_err(|e| err!("{}: the root ({e:?})", spec.identifier))?;
    Ok(Packed {
        identifier: spec.identifier.clone(),
        hash: sealed.hash(),
        commands: parsed.commands().map(<[u8]>::to_vec).collect(),
        display: parsed.displays(),
        seal: signed,
        listings: sealed.listings,
        files: spec
            .files
            .iter()
            .map(|file| (file.path.clone(), file.bytes.clone()))
            .collect(),
        trees: tree_files(spec)
            .with_context(|| format!("the tree files of {}", spec.identifier))?,
    })
}

/// The tree files of `spec`'s files over one block, by their paths in the
/// app's directory (docs/signing.md § Seals and Sets, Tree file), one for
/// each tree root.
///
/// # Errors
///
/// When a file's tree file does not fit the host's memory.
pub fn tree_files(spec: &AppSpec) -> Result<Vec<(String, Vec<u8>)>>
{
    let mut trees: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for file in &spec.files
    {
        let Some(path) = tree_file_path(&file.bytes)?
        else
        {
            continue;
        };
        if trees.contains_key(&path)
        {
            continue;
        }
        trees.insert(path, tree_file(&file.bytes)?);
    }
    Ok(trees.into_iter().collect())
}

/// The path, in the app's directory, of the tree file of `bytes`; `None`
/// for a file of one block or none, which has none.
///
/// # Errors
///
/// When the file is longer than a `u64` holds.
pub fn tree_file_path(bytes: &[u8]) -> Result<Option<String>>
{
    let length = u64::try_from(bytes.len()).context("a file longer than u64")?;
    if !Line::has_tree(length)
    {
        return Ok(None);
    }
    let root = app::tree::tree_root(bytes).map_err(|e| err!("its tree root ({e:?})"))?;
    let name = store::tree_file_name(&root);
    Ok(Some(format!(
        "{}/{}",
        store::TREES,
        String::from_utf8_lossy(&name)
    )))
}

/// The tree file of `bytes`, a file over one block: the bytes
/// `objsig::app::tree::stored::write` gives.
///
/// # Errors
///
/// When the file is of one block or none, or its tree file does not fit the
/// host's memory.
pub fn tree_file(bytes: &[u8]) -> Result<Vec<u8>>
{
    let length = u64::try_from(bytes.len()).context("a file longer than u64")?;
    ensure!(
        Line::has_tree(length),
        "a file of one block or none has no tree file"
    );
    let geometry = app::tree::Geometry::new(length).context("an empty file has no tree file")?;
    let len = app::tree::stored::file_len(&geometry)
        .and_then(|len| usize::try_from(len).ok())
        .context("a tree file longer than memory")?;
    let mut out = vec![0; len];
    app::tree::stored::write(bytes, &mut out).map_err(|e| err!("its tree file ({e:?})"))?;
    Ok(out)
}

/// [`Signer::sign`] of a seal's root in the app role under `identifier`.
///
/// # Errors
///
/// Those of [`Signer::sign`].
pub fn sign_seal(signer: &Signer, root: &[u8], identifier: &str) -> Result<Vec<u8>>
{
    signer.sign(root, RoleSet::of(&[Role::App]), identifier)
}

/// A row of a set: an app's identifier, the pin of its root, its seal hash
/// and its listing.
#[derive(Clone, Debug)]
pub struct Row
{
    /// The identifier.
    pub identifier: String,
    /// The pin of the root the seal's chain ends in.
    pub pin: Pin,
    /// The seal hash.
    pub hash: Digest,
    /// Whether the app has an unhidden `display` entry.
    pub display: bool,
    /// The command names of its unhidden `terminal` and `none` entries.
    pub commands: Vec<Vec<u8>>,
}

impl Row
{
    /// The row of `packed` under the root pin `pin`.
    pub fn of(packed: &Packed, pin: Pin) -> Self
    {
        Self {
            identifier: packed.identifier.clone(),
            pin,
            hash: packed.hash,
            display: packed.display,
            commands: packed.commands.clone(),
        }
    }
}

/// An encoded set: its root, the body of the signed set, and its
/// sub-listings, which lie beside it as `<set>.<i>`.
#[derive(Clone, Debug)]
pub struct EncodedSet
{
    /// The root.
    pub root: Vec<u8>,
    /// The sub-listings, in the order of the root's references.
    pub listings: Vec<Vec<u8>>,
}

/// The set of `rows` with the `sequence` `sequence`, its rows inline when the
/// root holds them.
///
/// # Errors
///
/// When two rows name one identifier, or the root or a sub-listing does not
/// encode.
pub fn encode_set(rows: &[Row], sequence: u64) -> Result<EncodedSet>
{
    let mut specs: Vec<(RowSpec<'_>, Vec<&[u8]>)> = rows
        .iter()
        .map(|row| {
            let mut commands: Vec<&[u8]> = row.commands.iter().map(Vec::as_slice).collect();
            commands.sort_by(|a, b| ident::key_cmp(a, b));
            (
                RowSpec {
                    identifier: row.identifier.as_bytes(),
                    pin: &row.pin,
                    seal_hash: &row.hash,
                    display: row.display,
                    commands: &[],
                },
                commands,
            )
        })
        .collect();
    specs.sort_by(|a, b| ident::key_cmp(a.0.identifier, b.0.identifier));
    let specs: Vec<RowSpec<'_>> = specs
        .iter()
        .map(|(spec, commands)| RowSpec { commands, ..*spec })
        .collect();
    if let Some(pair) = specs.windows(2).find(|pair| match pair
    {
        [a, b] => ident::key_cmp(a.identifier, b.identifier).is_eq(),
        _ => false,
    })
    {
        let id = pair.first().map_or(&b""[..], |row| row.identifier);
        bail!("two rows of a set name {}", String::from_utf8_lossy(id));
    }
    let root = |contents| {
        encode_into(app::ROOT_MAX, |out| {
            app::set::encode_root(&SetSpec { sequence, contents }, out)
        })
    };
    match root(ContentsSpec::Inline(&specs))
    {
        Ok(root) =>
        {
            return Ok(EncodedSet {
                root,
                listings: Vec::new(),
            });
        }
        Err(EncodeError::BufferTooSmall) =>
        {}
        Err(e) => bail!("the set's root does not encode ({e:?})"),
    }
    let listings = split(
        &specs,
        app::set::listing_fit,
        app::set::encode_listing,
        |row| row.identifier,
    )?;
    let digests: Vec<Digest> = listings
        .iter()
        .map(|(bytes, _)| crypto::sha512(bytes))
        .collect();
    let references = references(&listings, &digests)?;
    let root = root(ContentsSpec::Listings(&references))
        .map_err(|e| err!("the set's root does not encode ({e:?})"))?;
    Ok(EncodedSet {
        root,
        listings: listings.into_iter().map(|(bytes, _)| bytes).collect(),
    })
}

/// Write the store directory `dir` to hold `apps` alone: each app's
/// directory, by its seal hash, holding its files at their seal paths, its
/// signed seal and its sub-listings (`objsig::app::store`). Whatever else
/// `dir` held is removed.
///
/// # Errors
///
/// On an I/O failure.
pub fn write_store(dir: &Path, apps: &[Packed]) -> Result<()>
{
    if dir.exists()
    {
        fs::remove_dir_all(dir).with_context(|| format!("removing {}", dir.display()))?;
    }
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    for packed in apps
    {
        let app_dir = dir.join(app_directory(&packed.hash));
        let mut files: Vec<(String, &[u8])> = packed
            .files
            .iter()
            .map(|(path, bytes)| (path.clone(), bytes.as_slice()))
            .collect();
        files.push((store::SEAL.to_owned(), &packed.seal));
        files.extend(
            packed
                .trees
                .iter()
                .map(|(path, bytes)| (path.clone(), bytes.as_slice())),
        );
        files.extend(packed.listings.iter().enumerate().map(|(index, bytes)| {
            (
                format!("{}{index}", store::LISTING_PREFIX),
                bytes.as_slice(),
            )
        }));
        for (path, bytes) in files
        {
            let target = app_dir.join(&path);
            if let Some(parent) = target.parent()
            {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            fs::write(&target, bytes).with_context(|| format!("writing {}", target.display()))?;
        }
    }
    Ok(())
}

/// The name of the store directory of the app whose seal hash is `hash`.
pub fn app_directory(hash: &Digest) -> String
{
    String::from_utf8_lossy(&store::directory_name(hash)).into_owned()
}

/// Write the set `set`, signed by `signer` in the configuration role under
/// its install path `install` (relative to the sysroot), at `sysroot`/`install`,
/// and its sub-listings beside it as `<install>.<i>`, removing any other
/// sub-listing an earlier pack left; returns whether the set's bytes changed.
///
/// # Errors
///
/// On an I/O failure and the errors of [`Signer::sign`].
pub fn write_set(signer: &Signer, sysroot: &Path, install: &str, set: &EncodedSet) -> Result<bool>
{
    let name = format!("/{install}");
    let object = signer.sign(&set.root, RoleSet::of(&[Role::Configuration]), &name)?;
    let path = sysroot.join(install);
    if let Some(parent) = path.parent()
    {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let changed = fs::read(&path).ok().as_deref() != Some(object.as_slice());
    if changed
    {
        fs::write(&path, &object).with_context(|| format!("writing {}", path.display()))?;
    }
    for index in 0..app::MAX_LISTINGS
    {
        let listing = sysroot.join(format!("{install}.{index}"));
        match set.listings.get(index)
        {
            Some(bytes) =>
            {
                fs::write(&listing, bytes)
                    .with_context(|| format!("writing {}", listing.display()))?;
            }
            None if listing.exists() =>
            {
                fs::remove_file(&listing)
                    .with_context(|| format!("removing {}", listing.display()))?;
            }
            None => break,
        }
    }
    Ok(changed)
}

/// Pack the image store and the image set into the sysroot at `sysroot`: the
/// store `/system/apps/` of the base apps the sysroot installs every program
/// of ([`base::specs`]), each sealed and signed by `signer` under its
/// identifier, and the set `/system/config/apps.set` of their rows under
/// `signer`'s root, with the [`APP_SET_SEQUENCE`]; returns whether the set
/// changed. A sysroot that stages a services-layer harness
/// (`crate::svctest_stage::services_layer`) gets no base app: the base apps
/// are programs, and a services-layer image holds no file of the programs
/// layer (`crate::layers::Image::Services`), though the store and the set
/// lie in the services layer's rows.
///
/// # Errors
///
/// Those of `crate::svctest_stage::services_layer`, [`base::specs`],
/// [`pack`], [`write_store`], [`encode_set`] and [`write_set`].
pub fn pack_image(signer: &Signer, sysroot: &Path) -> Result<bool>
{
    let pin = signer.root_pin()?;
    let mut packed = Vec::new();
    let specs = if crate::svctest_stage::services_layer(sysroot)?
    {
        Vec::new()
    }
    else
    {
        base::specs(sysroot)?
    };
    for spec in specs
    {
        let app = pack(&spec, Layout::Fit, &NoInterpreters, &|body| {
            sign_seal(signer, body, &spec.identifier)
        })
        .with_context(|| format!("packing the base app {}", spec.identifier))?;
        packed.push(app);
    }
    let rows: Vec<Row> = packed.iter().map(|app| Row::of(app, pin)).collect();
    write_store(&sysroot.join(IMAGE_STORE), &packed)?;
    let set = encode_set(&rows, APP_SET_SEQUENCE)?;
    write_set(signer, sysroot, IMAGE_SET, &set)
}

/// The files under `sysroot` the image set may occupy, which the pack writes
/// afresh and the rootfs mirror's prune keeps: the signed set and each
/// sub-listing it can have.
pub fn image_set_files(sysroot: &Path) -> Vec<PathBuf>
{
    std::iter::once(sysroot.join(IMAGE_SET))
        .chain((0..app::MAX_LISTINGS).map(|index| sysroot.join(format!("{IMAGE_SET}.{index}"))))
        .collect()
}

/// The interpreters of a set with no app.
pub struct NoInterpreters;

impl Interpreters for NoInterpreters
{
    fn admit(&self, triple: &Triple) -> Result<()>
    {
        bail!("no app of the set is {}", triple.identifier)
    }
}
