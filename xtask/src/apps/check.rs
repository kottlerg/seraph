// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/apps/check.rs

//! The image check's reading of the stores and sets an image holds
//! (`crate::image_check`): every app directory a set's row names agrees with
//! its seal, file by file, unless it is a refusal fixture of the catalogue
//! (`svctest_fixtures::apps::APP_FIXTURES`) broken exactly as its defect
//! lists, a broken copy of the library app
//! (`test_sets::BROKEN_LIBRARIES`) or the broken-data app
//! (`test_sets::BROKEN_APP`) broken exactly as it is made, or the
//! leader app, whose `svctest_fixtures::apps::LEADER_CHANGED_FILE` is
//! changed.

use std::collections::{BTreeMap, BTreeSet};

use objsig::app::{self, AppError, Contents, Line, Listing, Seal, Set, store};
use svctest_fixtures::apps::{self as catalogue, AppDefect, TestSet};
use svctest_fixtures::statements;

use super::test_sets::{
    BROKEN_APP, BROKEN_CHANGED, BROKEN_LIBRARIES, BROKEN_SHORT, BrokenFile, LARGE_FILE, PLACES,
    Place, UNNAMED_FILE,
};
use super::{IMAGE_SET, IMAGE_STORE, app_directory};
use crate::error::{Result, ensure};
use crate::signing::body_of;

/// What is wrong with an app's directory against its set's row and its seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault
{
    /// No directory of the store is named by the row's seal hash.
    Absent,
    /// The directory holds no seal, or one whose trailer does not parse.
    NoSeal,
    /// The seal's root, or the sub-listing at the index, does not parse.
    Seal(Option<usize>, AppError),
    /// The SHA-512 of the seal's body is not the row's seal hash.
    Directory,
    /// The seal names another identifier than the row.
    Identifier,
    /// A file a line names is absent.
    Missing(String),
    /// A file is not as long as its line.
    Length(String),
    /// A file's SHA-512 is not its line's.
    Changed(String),
    /// A file's hash tree's root is not its line's.
    Tree(String),
    /// The tree file of a file that agrees with its line is absent, or is
    /// not the nodes of the line's tree (`objsig::app::tree::stored`).
    TreeFile(String),
    /// The directory holds a file its seal does not name: judged only when
    /// every sub-listing opens.
    Unnamed(String),
}

/// The faults a refusal fixture of `defect`, whose executable is `exec`,
/// shows, exactly: a defect a later reader refuses on the set or the chain
/// shows none here.
#[must_use]
pub fn expected(defect: AppDefect, exec: &str) -> Vec<Fault>
{
    match defect
    {
        AppDefect::ChangedFile | AppDefect::ChangedShared => vec![Fault::Changed(exec.to_owned())],
        AppDefect::MissingFile => vec![Fault::Missing(exec.to_owned())],
        AppDefect::FileLength => vec![Fault::Length(exec.to_owned())],
        AppDefect::ListingHash => vec![Fault::Seal(Some(0), AppError::ListingHash)],
        AppDefect::LineRole => vec![Fault::Seal(None, AppError::LineRole)],
        AppDefect::WrongSealHash => vec![Fault::Directory],
        AppDefect::WrongIdentifier => vec![Fault::Identifier],
        AppDefect::BelowFloor
        | AppDefect::WrongPin
        | AppDefect::InterpreterUnnamed
        | AppDefect::InterpreterUnmarked
        | AppDefect::IdentifierOutsidePrefix
        | AppDefect::GroupOutsidePrefix
        | AppDefect::PrefixNotUnder => Vec::new(),
    }
}

/// The faults of the app directory `files` (its files by path from the
/// directory) against the row of `identifier` and seal hash `hash`.
#[must_use]
pub fn faults(files: &BTreeMap<&str, &[u8]>, identifier: &[u8], hash: &app::Digest) -> Vec<Fault>
{
    if files.is_empty()
    {
        return vec![Fault::Absent];
    }
    let Some(body) = files
        .get(store::SEAL)
        .and_then(|object| body_of(object).ok())
    else
    {
        return vec![Fault::NoSeal];
    };
    let seal = match Seal::parse(body)
    {
        Ok(seal) => seal,
        Err(e) => return vec![Fault::Seal(None, e)],
    };
    let mut found = Vec::new();
    if crypto::sha512(body) != *hash
    {
        found.push(Fault::Directory);
    }
    if seal.identifier != identifier
    {
        found.push(Fault::Identifier);
    }
    let mut named: BTreeSet<String> = BTreeSet::from([store::SEAL.to_owned()]);
    let mut lines: Vec<Line<'_>> = Vec::new();
    match &seal.contents
    {
        Contents::Inline(items) => lines.extend(items.iter()),
        Contents::Listings(references) =>
        {
            for index in 0..references.count()
            {
                let name = format!("{}{index}", store::LISTING_PREFIX);
                let opened = files
                    .get(name.as_str())
                    .ok_or(AppError::ListingLength)
                    .and_then(|bytes| Listing::<Line<'_>>::open(bytes, &seal.contents, index));
                named.insert(name);
                match opened
                {
                    Ok(listing) => lines.extend(listing.items().iter()),
                    Err(e) => found.push(Fault::Seal(Some(index), e)),
                }
            }
        }
    }
    for line in &lines
    {
        let path = String::from_utf8_lossy(line.path).into_owned();
        named.insert(path.clone());
        let bytes = files.get(path.as_str()).copied();
        let tree = line.tree.map(|root| {
            format!(
                "{}/{}",
                store::TREES,
                String::from_utf8_lossy(&store::tree_file_name(root))
            )
        });
        if let Some(tree) = &tree
        {
            named.insert(tree.clone());
        }
        match line_fault(bytes, line, path.clone())
        {
            Some(fault) => found.push(fault),
            // A tree file is judged only beside a file that agrees with its
            // line, whose bytes give the nodes it must hold.
            None => found.extend(tree_file_fault(bytes, tree.as_deref(), files, path)),
        }
    }
    // A sub-listing that does not open hides the lines it lists, so the files
    // they name are not judged unnamed.
    if !found.iter().any(|fault| matches!(fault, Fault::Seal(..)))
    {
        found.extend(
            files
                .keys()
                .filter(|path| !named.contains(**path))
                .map(|path| Fault::Unnamed((*path).to_owned())),
        );
    }
    found
}

/// The fault of the file `bytes` at `path` against its line, if any.
fn line_fault(bytes: Option<&[u8]>, line: &Line<'_>, path: String) -> Option<Fault>
{
    let Some(bytes) = bytes
    else
    {
        return Some(Fault::Missing(path));
    };
    if u64::try_from(bytes.len()).ok() != Some(line.length)
    {
        return Some(Fault::Length(path));
    }
    if crypto::sha512(bytes) != *line.digest
    {
        return Some(Fault::Changed(path));
    }
    let tree = line
        .tree
        .map(|root| app::tree::tree_root(bytes).ok() != Some(*root));
    tree.unwrap_or(false).then_some(Fault::Tree(path))
}

/// The fault of the tree file at `tree`, if a line carries one, of the file
/// `bytes` at `path`, which agrees with its line: absent, or not the bytes
/// the packer writes for the file.
fn tree_file_fault(
    bytes: Option<&[u8]>,
    tree: Option<&str>,
    files: &BTreeMap<&str, &[u8]>,
    path: String,
) -> Option<Fault>
{
    let (bytes, tree) = (bytes?, tree?);
    let held = files.get(tree).copied();
    let want = super::tree_file(bytes).ok();
    (held.is_none() || held != want.as_deref()).then_some(Fault::TreeFile(path))
}

/// The files of a volume, by path from its root with a leading `/`, and its
/// directories by the same path.
pub struct Volume<'a>
{
    /// The files.
    pub files: &'a BTreeMap<String, Vec<u8>>,
    /// The directories.
    pub dirs: &'a BTreeSet<String>,
}

impl Volume<'_>
{
    /// The files under the directory `dir`, by path from it.
    fn under(&self, dir: &str) -> BTreeMap<&str, &[u8]>
    {
        let prefix = format!("{dir}/");
        self.files
            .range(prefix.clone()..)
            .take_while(|(path, _)| path.starts_with(&prefix))
            .filter_map(|(path, bytes)| Some((path.strip_prefix(&prefix)?, bytes.as_slice())))
            .collect()
    }
}

/// Which refusal fixtures a set must hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fixtures
{
    /// None: a set that holds no refusal fixture.
    None,
    /// Every one but those signed under the fixture chain, which the signing
    /// identity may lack.
    Unchained,
    /// Every one.
    All,
}

/// The faults the app `identifier` is built with, exactly: those of a broken
/// copy of the library app, the broken-data app's three files and the leader
/// app's changed file; none for any other identifier.
fn built_faults(identifier: &str) -> Vec<Fault>
{
    if identifier == catalogue::LEADER_APP
    {
        return vec![Fault::Changed(catalogue::LEADER_CHANGED_FILE.to_owned())];
    }
    if identifier == BROKEN_APP
    {
        return vec![
            Fault::Changed(BROKEN_CHANGED.to_owned()),
            Fault::Length(BROKEN_SHORT.to_owned()),
            Fault::Unnamed(UNNAMED_FILE.to_owned()),
        ];
    }
    BROKEN_LIBRARIES
        .iter()
        .find(|(broken, _)| *broken == identifier)
        .map_or_else(Vec::new, |(_, broken)| {
            vec![match broken
            {
                BrokenFile::Changed => Fault::Changed(LARGE_FILE.to_owned()),
                BrokenFile::Short | BrokenFile::Long => Fault::Length(LARGE_FILE.to_owned()),
                BrokenFile::Unnamed => Fault::Unnamed(UNNAMED_FILE.to_owned()),
                BrokenFile::Node | BrokenFile::NoTree => Fault::TreeFile(LARGE_FILE.to_owned()),
            }]
        })
}

/// Check the set at `set` and its store at `store_dir` on `volume`: the set
/// parses, each row's directory agrees with it as [`faults`] reads it, unless
/// the row is a refusal fixture broken as listed, the store holds no
/// directory no row names, and the set holds the fixtures `fixtures` says;
/// each fault is pushed to `faults_found`.
fn check_set(
    volume: &Volume<'_>,
    set: &str,
    store_dir: &str,
    fixtures: Fixtures,
    faults_found: &mut Vec<String>,
)
{
    let Some(object) = volume.files.get(set)
    else
    {
        faults_found.push(format!("{set}: absent"));
        return;
    };
    if !volume.dirs.contains(store_dir)
    {
        faults_found.push(format!("{store_dir}: absent"));
    }
    let parsed = body_of(object)
        .map_err(|e| format!("{e:#}"))
        .and_then(|body| Set::parse(body).map_err(|e| format!("{e:?}")));
    let set_root = match parsed
    {
        Ok(set_root) => set_root,
        Err(e) =>
        {
            faults_found.push(format!("{set}: does not parse ({e})"));
            return;
        }
    };
    let mut rows: Vec<app::Row<'_>> = Vec::new();
    match &set_root.contents
    {
        Contents::Inline(items) => rows.extend(items.iter()),
        Contents::Listings(references) =>
        {
            for index in 0..references.count()
            {
                let name = format!("{set}.{index}");
                let opened = volume
                    .files
                    .get(&name)
                    .ok_or(AppError::ListingLength)
                    .and_then(|bytes| {
                        Listing::<app::Row<'_>>::open(bytes, &set_root.contents, index)
                    });
                match opened
                {
                    Ok(listing) => rows.extend(listing.items().iter()),
                    Err(e) => faults_found.push(format!("{name}: does not open ({e:?})")),
                }
            }
        }
    }
    let mut named = BTreeSet::new();
    for row in &rows
    {
        let identifier = String::from_utf8_lossy(row.identifier).into_owned();
        let directory = app_directory(row.seal_hash);
        let found = faults(
            &volume.under(&format!("{store_dir}/{directory}")),
            row.identifier,
            row.seal_hash,
        );
        named.insert(directory);
        let wanted = catalogue::app_fixture(&identifier)
            .filter(|_| fixtures != Fixtures::None)
            .map_or_else(
                || built_faults(&identifier),
                |fixture| expected(fixture.defect, &format!("bin/{}", fixture.entry)),
            );
        if found != wanted
        {
            faults_found.push(format!(
                "{set}: the app {identifier} shows {found:?} where its row needs {wanted:?}"
            ));
        }
    }
    for path in volume.under(store_dir).keys()
    {
        let directory = path.split('/').next().unwrap_or(path);
        if !named.contains(directory)
        {
            faults_found.push(format!("{store_dir}/{path}: in no row's directory"));
        }
    }
    if fixtures != Fixtures::None
    {
        let listed: BTreeSet<&[u8]> = rows.iter().map(|row| row.identifier).collect();
        for fixture in catalogue::APP_FIXTURES
        {
            let required = fixtures == Fixtures::All || !fixture.defect.needs_fixture_chain();
            if required && !listed.contains(fixture.identifier.as_bytes())
            {
                faults_found.push(format!(
                    "{set}: no row of the fixture {}",
                    fixture.identifier
                ));
            }
        }
        // The control of the prefix fixtures, a seal inside the prefix the
        // fixture keys sign, which a verifier admits.
        if fixtures == Fixtures::All && !listed.contains(catalogue::PREFIXED_APP.as_bytes())
        {
            faults_found.push(format!(
                "{set}: no row of the fixture {}",
                catalogue::PREFIXED_APP
            ));
        }
    }
}

/// Check the stores and sets of the root volume `volume`: the image set and
/// store when `holds` holds their install paths, and each test set it holds
/// when the volume holds every file that set's apps copy or the set, the
/// fixtures set with the refusal fixtures `fixtures` says; a test set the
/// volume holds and `holds` does not is a fault.
///
/// # Errors
///
/// Naming every fault.
pub fn check(volume: &Volume<'_>, holds: &dyn Fn(&str) -> bool, fixtures: Fixtures) -> Result<()>
{
    let mut found = Vec::new();
    let image_set = format!("/{IMAGE_SET}");
    let image_store = format!("/{IMAGE_STORE}");
    if holds(&image_set)
    {
        check_set(volume, &image_set, &image_store, Fixtures::None, &mut found);
    }
    // The pack writes each test set whenever the sysroot installs every
    // file its apps copy (`Place::sources`), so an image that installs them
    // holds the set wherever its kind holds it.
    for Place {
        set,
        store,
        sources,
    } in PLACES
    {
        let source = sources
            .iter()
            .all(|path| volume.files.contains_key(&format!("/{path}")));
        let present = volume.files.contains_key(set) || volume.dirs.contains(store);
        if holds(set) && (source || present)
        {
            let wanted = if set == TestSet::Fixtures.set_path()
            {
                fixtures
            }
            else
            {
                Fixtures::None
            };
            check_set(volume, set, store, wanted, &mut found);
        }
        else if present
        {
            found.push(format!("{set}: a test set the image's kind does not hold"));
        }
    }
    // The pack writes the test statement's machine set only when the
    // identity holds the machine test root too (`super::statements`), so it
    // is checked where it lies.
    let machine_set = format!("{}/{}", statements::CONFIG_DIR, statements::SET_NAME);
    let machine_store = statements::STORE_DIR;
    if volume.files.contains_key(&machine_set) || volume.dirs.contains(machine_store)
    {
        if holds(&machine_set)
        {
            check_set(
                volume,
                &machine_set,
                machine_store,
                Fixtures::None,
                &mut found,
            );
        }
        else
        {
            found.push(format!(
                "{machine_set}: a test statement the image's kind does not hold"
            ));
        }
    }
    // The image set of the machine set, written with the statement, lists the
    // machine store's app too.
    let machine_image_set = statements::IMAGE_SET;
    if volume.files.contains_key(machine_image_set)
    {
        if holds(machine_image_set)
        {
            check_set(
                volume,
                machine_image_set,
                machine_store,
                Fixtures::None,
                &mut found,
            );
        }
        else
        {
            found.push(format!(
                "{machine_image_set}: a test set the image's kind does not hold"
            ));
        }
    }
    ensure!(
        found.is_empty(),
        "its stores and sets do not agree with their seals:\n  {}",
        found.join("\n  ")
    );
    Ok(())
}
