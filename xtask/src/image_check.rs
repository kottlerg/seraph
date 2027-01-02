// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/image_check.rs

//! The check every pack makes of the disk images it has written
//! (`crate::disk::create_disk_image`): every FAT volume read by an independent
//! reader, `fsck.fat -n` (dosfstools), which reports any structure it does not
//! accept and changes nothing, then the ESP of `disk.img` read back against its
//! installed files. No image a pack writes is left unchecked.
//!
//! The check reads the GPT of each image the pack wrote through vfsd's GPT
//! parser, copies each partition other than swap, the one raw partition a pack
//! writes, to a file under `target/xtask/image-check/`, and runs `fsck.fat -n`
//! on the copy. It fails on the first volume `fsck.fat` does not pass, printing
//! what `fsck.fat` printed.
//!
//! It then reads the ESP, the root and the data partition with xtask's FAT
//! reader (`crate::fat_read`) and checks that the root and data partitions hold
//! only what the kind of image the pack wrote holds (`crate::layers::Image`):
//! nothing for the kernel layer's image, no file of the programs layer for a
//! services-layer harness's, no test feature for the default image, and no file
//! the layer record's install rows do not place, each file placed by its install
//! path as `crate::layers::installed` places it. A pack that wrote a file
//! outside its kind fails, naming every such file.
//!
//! It then checks the release note of every ELF file on the root and data
//! partitions outside `/system/kernel/` (`crate::release_note`): each must
//! declare the image's release, read with the decoder procmgr refuses a create
//! with, apart from the release fixtures `svctest_fixtures::RELEASE_FIXTURES`
//! lists, each of which must be refused exactly as listed. A pack holding a
//! binary that does not fails, naming every such file and its judgement.
//!
//! It then checks the app stores and sets on the root partition
//! (`crate::apps::check`): the image set and store in every image that holds
//! the services layer, and each test set the image's kind holds, every app
//! directory a row names agreeing with its seal file by file, apart from the
//! refusal fixtures `svctest_fixtures::apps::APP_FIXTURES` lists, each of
//! which must be broken exactly as listed. A pack holding an app that does not
//! fails, naming every fault.
//!
//! It then checks that every object on the ESP equals the installed file it
//! copies, as composition checks the ESP it writes (`crate::esp::check`): the
//! installed files and the bundle lists are those on the root partition, under
//! `/system/config/bundle/`, or, for the kernel layer's image, whose root partition
//! holds nothing, the sysroot's, whose ktest bundle must then name only files of
//! the kernel layer; the bundle's entries choose the harness. A pack that wrote
//! one side alone fails, naming the object. A pack that writes substitutes in
//! place of installed files (the `signing` case's refusal images,
//! `crate::disk::create_disk_image_substituting`) skips the ESP check, since
//! its ESP is by design no copy of its installed files.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::process::Command;

use boot_protocol::role_guids;
use vfsd_gpt::{GptEntry, PartitionList};

use crate::arch::Arch;
use crate::argparse::ValueEnum as _;
use crate::bundle::{self, Harness};
use crate::error::{Context, Result, bail, ensure};
use crate::fat_read::{self, Node};
use crate::layers::{self, Image, Layer, Role};
use crate::util::{require_tool, step};
use crate::{apps, release_note};
use crate::{disk, esp, gpt};

/// What the check of a pack's images reads besides the FAT volumes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EspCheck
{
    /// The ESP of the main image against the installed files
    /// ([`check_esp_copies`]).
    Copies,
    /// Nothing: the pack wrote substitutes, so its ESP is no copy of the
    /// installed files by design.
    Skipped,
}

/// Check the images a pack wrote: each FAT volume of `main`, and of `data` when
/// the pack wrote one, with `fsck.fat -n`, copying each volume under `work`
/// first; then that the root and data partitions hold only what an image of the
/// kind `image` holds ([`check_contents`]) and every binary on them declares the
/// release it must ([`check_releases`]); then, as `esp` says, the ESP of
/// `main` against the installed files it copies: those on its root partition,
/// or, for the kernel layer's image, whose root partition holds none, those of
/// the sysroot at `sysroot` ([`check_esp_copies`]).
///
/// # Errors
/// Fails when `fsck.fat` is not on `PATH`, an image's GPT does not parse, a
/// partition cannot be copied or read, `fsck.fat` does not pass a volume, a
/// partition holds a file the image's kind does not, a binary's release note is not
/// what [`check_releases`] requires, or an object on the ESP
/// of `main` is not the installed file it copies.
pub fn check(
    main: &Path,
    data: Option<&Path>,
    esp: EspCheck,
    image: Image,
    sysroot: &Path,
    work: &Path,
) -> Result<()>
{
    let (volumes, checked) = check_volumes(main, data, work)?;
    check_contents(&volumes, image)
        .with_context(|| format!("the images of {} (a {})", main.display(), image.label()))?;
    check_releases(&volumes)
        .with_context(|| format!("the images of {} (a {})", main.display(), image.label()))?;
    check_apps(&volumes, image)
        .with_context(|| format!("the images of {} (a {})", main.display(), image.label()))?;
    check_session_creators(&volumes.root)
        .with_context(|| format!("the images of {} (a {})", main.display(), image.label()))?;
    match esp
    {
        EspCheck::Copies =>
        {
            check_esp_copies(&volumes, image, sysroot)
                .with_context(|| format!("the ESP of {}", main.display()))?;
            step(&format!(
                "Image check: fsck.fat passed {checked} FAT volumes; the partitions hold only what \
                 their kind holds ({}), each binary declaring its release, each app agreeing \
                 with its seal and no recipe but sessiond's a session creator; every object on \
                 the ESP of {} is its installed file",
                image.label(),
                main.display()
            ));
        }
        EspCheck::Skipped => step(&format!(
            "Image check: fsck.fat passed {checked} FAT volumes; the partitions hold only what \
             their kind holds ({}), each binary declaring its release, each app agreeing with \
             its seal and no recipe but sessiond's a session creator; the ESP holds substitutes, \
             so it is not checked against the installed files",
            image.label()
        )),
    }
    Ok(())
}

/// The checks of an image's FAT volumes that hold whoever wrote them, a pack or
/// a guest: each FAT volume of `main`, and of `data` when there is one, copied
/// under `work` and passed by `fsck.fat -n`, then the ESP, the root and the data
/// partition walked by xtask's FAT reader, which checks the structure it walks
/// ([`fat_read::read_volume`]). Returns what those three hold, and how many
/// volumes `fsck.fat` passed. Every pack's check ([`check`]) and the
/// `fs-persist` case, between its boots, make them here.
///
/// # Errors
/// Fails when `fsck.fat` is not on `PATH`, an image's GPT does not parse, a
/// partition cannot be copied or read, or either refuses a volume.
pub fn check_volumes(main: &Path, data: Option<&Path>, work: &Path) -> Result<(Volumes, usize)>
{
    let fsck = require_tool("fsck.fat")?;
    fs::create_dir_all(work).with_context(|| format!("failed to create {}", work.display()))?;
    let mut checked = 0usize;
    for image in std::iter::once(main).chain(data)
    {
        checked = checked.saturating_add(check_image(&fsck, image, work)?);
    }
    Ok((Volumes::read(main, data)?, checked))
}

/// The files of the ESP, the root and the data partition of an image, read
/// with xtask's FAT reader, by path from each volume's root, and the
/// architecture the root partition's type names.
pub struct Volumes
{
    arch: Arch,
    esp: BTreeMap<String, Vec<u8>>,
    pub root: BTreeMap<String, Vec<u8>>,
    /// The directories of the root partition, by the same paths.
    root_dirs: BTreeSet<String>,
    pub data: BTreeMap<String, Vec<u8>>,
}

impl Volumes
{
    /// Read the ESP and the root partition of `main`, and the data partition
    /// of `data` when the pack wrote one, of `main` otherwise.
    ///
    /// # Errors
    /// When an image's GPT does not parse, it has not one partition of each
    /// role, or a volume does not read.
    fn read(main: &Path, data: Option<&Path>) -> Result<Self>
    {
        let (esp, ()) = read_partition(main, "ESP", |guid| {
            (*guid == gpt::EFI_SYSTEM_PARTITION).then_some(())
        })?;
        let ((root, root_dirs), arch) = read_tree(main, "root partition", |guid| match *guid
        {
            role_guids::SERAPH_ROOT_X86_64 => Some(Arch::X86_64),
            role_guids::SERAPH_ROOT_RISCV64 => Some(Arch::Riscv64),
            _ => None,
        })?;
        let (data, ()) = read_partition(data.unwrap_or(main), "data partition", |guid| {
            (*guid == role_guids::SERAPH_DATA).then_some(())
        })?;
        Ok(Self {
            arch,
            esp,
            root,
            root_dirs,
            data,
        })
    }
}

/// The files of the one partition of the GPT image at `image` whose type GUID
/// `kind` maps to a value, the `what` of the image, and that value.
///
/// # Errors
/// When the image's GPT does not parse, not one partition has such a type, or
/// its volume does not read.
fn read_partition<T>(
    image: &Path,
    what: &str,
    kind: impl Fn(&[u8; 16]) -> Option<T>,
) -> Result<(BTreeMap<String, Vec<u8>>, T)>
{
    read_tree(image, what, kind).map(|((files, _), value)| (files, value))
}

/// [`read_partition`], with the volume's directories beside its files.
///
/// # Errors
/// As [`read_partition`].
fn read_tree<T>(
    image: &Path,
    what: &str,
    kind: impl Fn(&[u8; 16]) -> Option<T>,
) -> Result<(Tree, T)>
{
    let block = u64::from(disk::logical_block_size(image)?);
    let mut file =
        File::open(image).with_context(|| format!("failed to open {}", image.display()))?;
    let parts = partitions(&mut file, image, block)?;
    let (part, value) = one_partition(&parts, kind)
        .with_context(|| format!("the {what} of {}", image.display()))?;
    let offset = part
        .first_lba
        .checked_mul(block)
        .with_context(|| format!("the {what} of {} lies past u64", image.display()))?;
    let tree = fat_read::read_volume(&mut file, offset, u32::try_from(block)?)
        .with_context(|| format!("reading the {what} of {}", image.display()))?;
    Ok((files(tree), value))
}

/// Check the app stores and sets on the root partition of `volumes`, those an
/// image of the kind `image` holds (`crate::apps::check`), the fixtures set
/// with every refusal fixture when the build's signing identity holds the
/// prefix fixture keys, as one xtask generated always does.
///
/// # Errors
/// Naming every fault.
fn check_apps(volumes: &Volumes, image: Image) -> Result<()>
{
    let holds = |install: &str| {
        layers::install_row(install.trim_start_matches('/')).is_some_and(|row| image.holds(row))
    };
    let fixtures = if crate::signing::identity_has_fixture_keys()
    {
        apps::check::Fixtures::All
    }
    else
    {
        apps::check::Fixtures::Unchained
    };
    let volume = apps::check::Volume {
        files: &volumes.root,
        dirs: &volumes.root_dirs,
    };
    apps::check::check(&volume, &holds, fixtures)
}

/// The binary of sessiond, the one service a recipe may create with a session
/// creator.
const SESSIOND_BINARY: &str = "/system/services/sessiond";

/// Check that no service recipe among the root partition's `files` (a file
/// named `*.svc`, wherever it lies, so a test recipe a staging copies into
/// svcmgr's directory is checked too) creates its service with a session
/// creator (`session_creator = yes`) unless its binary is sessiond's: sessiond
/// is the one holder of the session-creator kind (docs/threat-model.md). Each
/// recipe is read with svcmgr's own parser, so a recipe that parser refuses,
/// which svcmgr never launches, carries no flag.
///
/// # Errors
/// Naming every other recipe that sets the flag.
fn check_session_creators(files: &BTreeMap<String, Vec<u8>>) -> Result<()>
{
    let faults: Vec<String> = files
        .iter()
        .filter_map(|(path, bytes)| {
            let stem = path.rsplit('/').next()?.strip_suffix(".svc")?;
            // svcmgr parses a recipe's body, its signature trailer stripped; a
            // body that does not parse is no recipe svcmgr starts.
            let body = match crate::signing::body_of(bytes)
            {
                Ok(body) => body,
                Err(e) =>
                {
                    return Some(format!("{path}, a recipe whose trailer is not read: {e:#}"));
                }
            };
            let def = svcmgr_defs::parse::parse(stem, std::str::from_utf8(body).ok()?).ok()?;
            (def.session_creator && def.binary != SESSIOND_BINARY)
                .then(|| format!("{path}, a session creator for {}", def.binary))
        })
        .collect();
    ensure!(
        faults.is_empty(),
        "they hold recipes of a session creator other than sessiond:\n  {}",
        faults.join("\n  ")
    );
    Ok(())
}

/// Check that every file of the root and data partitions of `volumes` is one an
/// image of the kind `image` holds, by its install path (its path on the root
/// partition, or `/data/owners` and its path on the data partition), as the layer
/// record places it ([`layers::installed`]), and that the root partition holds
/// the owners' tree only as the decoy of a kind that carries one
/// ([`disk::root_carries_decoy`]).
///
/// # Errors
/// Naming every file the kind does not hold, every one no install row
/// places, and every file of the owners' tree on the root partition of a kind
/// that carries no decoy.
fn check_contents(volumes: &Volumes, image: Image) -> Result<()>
{
    let files = install_paths(volumes);
    let mut faults: Vec<String> = volumes
        .root
        .keys()
        .filter(|path| path.starts_with("/data/owners/") && !disk::root_carries_decoy(image))
        .map(|path| format!("{path}, owners' storage on the root partition"))
        .collect();
    for (install, bytes) in files
    {
        match layers::installed(&install, || Ok(bytes.clone()))
        {
            Ok(placed) if image.holds(placed) =>
            {}
            Ok(placed) => faults.push(format!(
                "/{install}, a {} of the {:?} layer",
                match placed.role
                {
                    Role::System => "system file",
                    Role::Test => "test feature",
                    Role::Packed => "packed file",
                },
                placed.layer
            )),
            Err(e) => faults.push(format!("{e:#}")),
        }
    }
    ensure!(
        faults.is_empty(),
        "they hold files the kind does not:\n  {}",
        faults.join("\n  ")
    );
    Ok(())
}

/// The install path the content check names a partition's file by: its path
/// on the root partition, or `data/owners/` and its path on the data
/// partition, without a leading `/`.
fn install_paths(volumes: &Volumes) -> impl Iterator<Item = (String, &Vec<u8>)>
{
    volumes
        .root
        .iter()
        .map(|(path, bytes)| (path.trim_start_matches('/').to_owned(), bytes))
        .chain(volumes.data.iter().map(|(path, bytes)| {
            (
                format!("data/owners/{}", path.trim_start_matches('/')),
                bytes,
            )
        }))
}

/// Check that every ELF file of the root and data partitions of `volumes` outside
/// `/system/kernel/` (the kernel and the bootloader, which neither procmgr nor init
/// loads) is judged as procmgr's decoder judges it at create
/// ([`release_note::judge`]) as [`release_note::expected`] requires: this build's
/// release, or the refusal of a release fixture's defect.
///
/// # Errors
/// Naming every binary judged otherwise, with its judgement.
fn check_releases(volumes: &Volumes) -> Result<()>
{
    let faults: Vec<String> = install_paths(volumes)
        .filter(|(install, bytes)| {
            bytes.starts_with(b"\x7fELF") && !install.starts_with("system/kernel/")
        })
        .filter_map(|(install, bytes)| {
            let judged = release_note::judge(bytes, volumes.arch);
            let wanted = Some(release_note::expected(&install));
            (judged != wanted).then(|| {
                format!(
                    "/{install}: {}, where it must be {}",
                    release_note::describe(judged),
                    release_note::describe(wanted)
                )
            })
        })
        .collect();
    ensure!(
        faults.is_empty(),
        "they hold binaries whose release note is not the one required:\n  {}",
        faults.join("\n  ")
    );
    Ok(())
}

/// Check that every object on the ESP of `volumes` equals the installed file it
/// copies ([`esp::check`]): the installed files and the bundle lists are those
/// of the root partition, or, for an image of the kernel layer, those of the
/// sysroot at `sysroot`, whose bundle list must then name only files of the
/// kernel layer.
///
/// # Errors
/// When a bundle list does not parse, a sysroot file cannot be read, the ktest
/// bundle names a file above the kernel layer, or the check fails.
fn check_esp_copies(volumes: &Volumes, image: Image, sysroot: &Path) -> Result<()>
{
    let from_sysroot = |install: &str| -> Result<Option<Vec<u8>>> {
        let path = sysroot.join(install.trim_start_matches('/'));
        match fs::read(&path)
        {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("failed to read {}", path.display())),
        }
    };
    let from_root =
        |install: &str| -> Result<Option<Vec<u8>>> { Ok(volumes.root.get(install).cloned()) };
    let installed: &dyn Fn(&str) -> Result<Option<Vec<u8>>> = if image == Image::Kernel
    {
        &from_sysroot
    }
    else
    {
        &from_root
    };
    let lists = installed_lists(volumes.arch, installed).context("reading the bundle lists")?;
    if image == Image::Kernel
    {
        let ktest = installed_list(volumes.arch, Harness::Ktest, installed)?
            .context("the sysroot installs no ktest bundle list")?;
        let above: Vec<&String> = std::iter::once(&ktest.init)
            .chain(&ktest.entries)
            .filter(|entry| {
                layers::install_row(entry.trim_start_matches('/'))
                    .is_none_or(|install| install.layer != Layer::Kernel)
            })
            .collect();
        ensure!(
            above.is_empty(),
            "the ktest bundle names {above:?}, which no install row places in the kernel layer"
        );
    }
    esp::check(&volumes.esp, installed, volumes.arch, &lists).context(
        if image == Image::Kernel
        {
            "it is not copies of the sysroot's installed files"
        }
        else
        {
            "it is not copies of the installed files on its root partition"
        },
    )
}

/// The one partition of `parts` whose type GUID `kind` maps to a value, and that value.
///
/// # Errors
/// When no partition, or more than one, has such a type.
fn one_partition<T>(
    parts: &[GptEntry],
    kind: impl Fn(&[u8; 16]) -> Option<T>,
) -> Result<(&GptEntry, T)>
{
    let mut found = parts
        .iter()
        .filter_map(|part| kind(&part.type_guid).map(|value| (part, value)));
    let first = found.next().context("no partition has its type")?;
    ensure!(found.next().is_none(), "two partitions have its type");
    Ok(first)
}

/// A volume's files, by path from its root, with their bytes, and its
/// directories, by the same paths.
type Tree = (BTreeMap<String, Vec<u8>>, BTreeSet<String>);

/// The files of a volume's tree, by path from its root, with their bytes,
/// and its directories.
fn files(tree: BTreeMap<String, Node>) -> Tree
{
    let mut files = BTreeMap::new();
    let mut dirs = BTreeSet::new();
    for (path, node) in tree
    {
        match node
        {
            Node::File(bytes) =>
            {
                files.insert(path, bytes);
            }
            Node::Dir =>
            {
                dirs.insert(path);
            }
        }
    }
    (files, dirs)
}

/// The bundle list of each harness that has one for `arch` among the installed
/// files `installed` returns by install path, parsed.
///
/// # Errors
/// When a harness has two lists for `arch`, a list is not UTF-8 or does not
/// parse, or `installed` fails.
fn installed_lists(
    arch: Arch,
    installed: &dyn Fn(&str) -> Result<Option<Vec<u8>>>,
) -> Result<Vec<bundle::BundleList>>
{
    let mut lists = Vec::new();
    for harness in Harness::VARIANTS
    {
        lists.extend(installed_list(arch, *harness, installed)?);
    }
    Ok(lists)
}

/// The bundle list of `harness` for `arch` among the installed files
/// `installed` returns ([`bundle::list_name`]), parsed; `None` when neither of
/// its names is installed.
///
/// # Errors
/// As [`installed_lists`].
fn installed_list(
    arch: Arch,
    harness: Harness,
    installed: &dyn Fn(&str) -> Result<Option<Vec<u8>>>,
) -> Result<Option<bundle::BundleList>>
{
    let path = |name: &str| format!("/{}/{name}", bundle::LIST_DIR);
    let own = format!("{}.{arch}.list", harness.name());
    let shared = format!("{}.list", harness.name());
    if installed(&path(&own))?.is_none() && installed(&path(&shared))?.is_none()
    {
        return Ok(None);
    }
    let name = bundle::list_name(arch, harness, |name| {
        installed(&path(name)).is_ok_and(|bytes| bytes.is_some())
    })?;
    let path = path(&name);
    let bytes = installed(&path)?.with_context(|| format!("{path} is not installed"))?;
    let text = std::str::from_utf8(&bytes).with_context(|| format!("{path} is not UTF-8"))?;
    bundle::parse_list(text)
        .map(Some)
        .with_context(|| format!("parsing {path}"))
}

/// The partitions of the GPT image `image`, open as `file`, of `block`-byte blocks, read
/// through vfsd's parser.
fn partitions(file: &mut File, image: &Path, block: u64) -> Result<Vec<GptEntry>>
{
    let header_block = read_at(file, block, block)?;
    let Ok(header) = vfsd_gpt::parse_header(&header_block, 1)
    else
    {
        bail!("{} has a GPT header vfsd's parser refuses", image.display());
    };
    let mut list = PartitionList::reserve().context("no memory for the partition list")?;
    let read = vfsd_gpt::collect_partitions(&header, &mut list, |lba, buf| {
        lba.checked_mul(block)
            .and_then(|at| read_at(file, at, block).ok())
            .filter(|bytes| bytes.len() == buf.len())
            .map(|bytes| buf.copy_from_slice(&bytes))
            .is_some()
    });
    ensure!(
        read.is_ok(),
        "the GPT walk of {} stopped early",
        image.display()
    );
    Ok(list.into_entries())
}

/// Check each FAT volume of the GPT image at `image` with `fsck`, copying it to `work` first;
/// returns how many it checked.
fn check_image(fsck: &Path, image: &Path, work: &Path) -> Result<usize>
{
    let block = u64::from(disk::logical_block_size(image)?);
    let mut file =
        File::open(image).with_context(|| format!("failed to open {}", image.display()))?;
    let parts = partitions(&mut file, image, block)?;

    let stem = image.file_stem().unwrap_or_default().to_string_lossy();
    let mut checked = 0usize;
    for (index, part) in parts.iter().enumerate()
    {
        if part.type_guid == role_guids::SERAPH_SWAP
        {
            continue;
        }
        let number = index.saturating_add(1);
        let copy = work.join(format!("{stem}-p{number}.img"));
        let (Some(offset), Some(len)) = (
            part.first_lba.checked_mul(block),
            part.length_lba.checked_mul(block),
        )
        else
        {
            bail!("partition {number} of {} lies past u64", image.display());
        };
        copy_range(&mut file, offset, len, &copy)
            .with_context(|| format!("failed to copy partition {number} of {}", image.display()))?;
        let output = Command::new(fsck)
            .arg("-n")
            .arg(&copy)
            .output()
            .with_context(|| format!("failed to launch {}", fsck.display()))?;
        if !output.status.success()
        {
            bail!(
                "fsck.fat -n does not pass partition {number} of {} ({}):\n{}{}",
                image.display(),
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        fs::remove_file(&copy).with_context(|| format!("failed to remove {}", copy.display()))?;
        checked = checked.saturating_add(1);
    }
    Ok(checked)
}

/// The `len` bytes of `file` at byte `at`.
fn read_at(file: &mut File, at: u64, len: u64) -> Result<Vec<u8>>
{
    file.seek(SeekFrom::Start(at))
        .context("failed to seek in the image")?;
    let mut bytes = Vec::new();
    file.take(len)
        .read_to_end(&mut bytes)
        .context("failed to read the image")?;
    Ok(bytes)
}

/// Copy the `len` bytes of `file` at byte `at` to a new file at `dest`.
fn copy_range(file: &mut File, at: u64, len: u64, dest: &Path) -> Result<()>
{
    file.seek(SeekFrom::Start(at))
        .context("failed to seek in the image")?;
    let mut out =
        File::create(dest).with_context(|| format!("failed to create {}", dest.display()))?;
    let copied = io::copy(&mut file.take(len), &mut out).context("failed to copy")?;
    ensure!(
        copied == len,
        "the image ends {} bytes into the partition",
        copied
    );
    Ok(())
}

#[cfg(test)]
mod tests
{
    use std::path::PathBuf;

    use super::*;
    use crate::fat::{self, Entry, Kind};

    const MIB: u64 = 1024 * 1024;

    /// A riscv64 binary declaring this build's release, told apart by `tag`,
    /// which follows it.
    fn bin(tag: &str) -> Vec<u8>
    {
        release_note::binary(Arch::Riscv64, tag.as_bytes())
    }

    /// The FAT tree of the host directory `dir`, in name order.
    fn tree(dir: &Path) -> Vec<Entry>
    {
        let mut paths: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        paths.sort();
        paths
            .into_iter()
            .map(|path| Entry {
                name: path.file_name().unwrap().to_str().unwrap().to_owned(),
                kind: if path.is_dir()
                {
                    Kind::Dir(tree(&path))
                }
                else
                {
                    let len = fs::metadata(&path).unwrap().len();
                    Kind::File { path, len }
                },
            })
            .collect()
    }

    /// Write `bytes` at `path` under `dir`, creating its directories.
    fn put(dir: &Path, path: &str, bytes: &[u8])
    {
        let full = dir.join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, bytes).unwrap();
    }

    /// Write at `image` a riscv64 GPT image of 512-byte blocks holding an ESP, a root and a
    /// data partition of 17 MiB each, with the trees under `esp`, `root` and `data`.
    fn pack(image: &Path, esp: &Path, root: &Path, data: &Path)
    {
        let first = MIB / 512;
        let blocks = 17 * MIB / 512;
        let partitions = [
            gpt::Partition {
                name: "ESP",
                type_guid: gpt::EFI_SYSTEM_PARTITION,
                unique_guid: [1; 16],
                first_lba: first,
                blocks,
                attributes: 0,
            },
            gpt::Partition {
                name: "ROOT",
                type_guid: role_guids::SERAPH_ROOT_RISCV64,
                unique_guid: [2; 16],
                first_lba: first + blocks,
                blocks,
                attributes: 0,
            },
            gpt::Partition {
                name: "DATA",
                type_guid: role_guids::SERAPH_DATA,
                unique_guid: [4; 16],
                first_lba: first + 2 * blocks,
                blocks,
                attributes: 0,
            },
        ];
        let total = 2 * MIB + 3 * 17 * MIB;
        let table = gpt::Table {
            block_size: 512,
            total_blocks: total / 512,
            disk_guid: [3; 16],
            partitions: &partitions,
        };
        let regions = gpt::encode(&table, gpt::Overlaps::Refused).unwrap();
        let mut file = File::create(image).unwrap();
        file.set_len(total).unwrap();
        for region in regions
        {
            file.seek(SeekFrom::Start(region.offset)).unwrap();
            std::io::Write::write_all(&mut file, &region.bytes).unwrap();
        }
        for (part, dir) in partitions.iter().zip([esp, root, data])
        {
            fs::create_dir_all(dir).unwrap();
            fat::write_volume(
                &mut file,
                part.first_lba * 512,
                17 * MIB,
                512,
                1,
                &tree(dir),
                &[],
            )
            .unwrap();
        }
    }

    /// A riscv64 image at `dir/disk.img` of an ESP and a root partition that agree and a data
    /// partition, from the trees under `dir/esp`, `dir/root` and `dir/data`; returns the
    /// first three paths.
    fn fixture(dir: &Path) -> (PathBuf, PathBuf, PathBuf)
    {
        let _ = fs::remove_dir_all(dir);
        let (esp, root, image) = (dir.join("esp"), dir.join("root"), dir.join("disk.img"));
        put(&dir.join("data"), "notes/a.txt", b"data");
        for (path, bytes) in [
            ("system/kernel/boot.efi", b"MZ bootloader".as_slice()),
            ("system/kernel/kernel", bin("kernel").as_slice()),
            ("system/services/init", bin("init").as_slice()),
            ("system/services/vfsd", bin("vfsd").as_slice()),
            ("system/tests/ktest", bin("ktest").as_slice()),
            (
                "system/config/bundle/init.list",
                b"init /system/services/init\n/system/services/vfsd\n",
            ),
            (
                "system/config/bundle/ktest.list",
                b"init /system/tests/ktest\n",
            ),
        ]
        {
            put(&root, path, bytes);
        }
        put(&esp, "EFI/seraph/boot.efi", b"MZ bootloader");
        put(&esp, "EFI/BOOT/BOOTRISCV64.EFI", b"MZ bootloader");
        put(&esp, "EFI/seraph/kernel", bin("kernel").as_slice());
        let index = write_indexed(
            &esp.join("EFI/seraph/bootstrap.bundle"),
            &[
                ("init", bin("init").as_slice()),
                ("/system/services/vfsd", bin("vfsd").as_slice()),
            ],
        );
        put(&root, &bundle::INDEX_NAME[1..], &index);
        // The image set and its store, which every image holding the
        // services layer carries: no app.
        let set = apps::encode_set(&[], apps::APP_SET_SEQUENCE).unwrap();
        put(&root, apps::IMAGE_SET, &set.root);
        fs::create_dir_all(root.join(apps::IMAGE_STORE)).unwrap();
        pack(&image, &esp, &root, &dir.join("data"));
        (esp, root, image)
    }

    /// Write at `path` the bundle of the `(name, object)` entries `entries`
    /// and, last, their index, unsigned, which it returns.
    fn write_indexed(path: &Path, entries: &[(&str, &[u8])]) -> Vec<u8>
    {
        let mut lines: Vec<crate::signing::IndexEntry> = entries
            .iter()
            .map(|(name, object)| ((*name).to_owned(), objsig::index::body_digest(object)))
            .collect();
        lines.sort();
        let index = crate::signing::index_body_as(&lines, objsig::Names::Bundle).unwrap();
        let mut all: Vec<(String, Vec<u8>)> = entries
            .iter()
            .map(|(name, object)| ((*name).to_owned(), object.to_vec()))
            .collect();
        all.push((bundle::INDEX_NAME.to_owned(), index.clone()));
        bundle::write_bundle(path, u32::try_from(all.len()).unwrap(), &all).unwrap();
        index
    }

    /// The ESP check of the image at `image` against its root partition.
    fn esp_copies(image: &Path) -> Result<()>
    {
        check_esp_copies(
            &Volumes::read(image, None)?,
            Image::Harness,
            Path::new("/nonexistent"),
        )
    }

    /// The content check of the image at `image` as an image of the kind `kind`.
    fn contents(image: &Path, kind: Image) -> Result<()>
    {
        check_contents(&Volumes::read(image, None)?, kind)
    }

    /// A directory under the host's temporary directory, unique to this process and `name`.
    fn scratch(name: &str) -> PathBuf
    {
        std::env::temp_dir().join(format!("seraph-image-check-{name}-{}", std::process::id()))
    }

    // Defect caught: an image whose ESP and root partition disagree (a repack that changed one
    // side alone) passing the check, or an image packed from one sysroot refused: the volumes
    // read at the wrong partition, the architecture or the bundle list taken from the wrong
    // place.
    #[test]
    fn an_image_whose_esp_differs_from_its_root_partition_is_refused()
    {
        let dir = scratch("esp");
        let (esp, root, image) = fixture(&dir);
        esp_copies(&image).unwrap();

        put(
            &root,
            "system/services/vfsd",
            bin("vfsd, rebuilt").as_slice(),
        );
        pack(&image, &esp, &root, &dir.join("data"));
        let error = format!("{:#}", esp_copies(&image).unwrap_err());
        assert!(
            error.contains(
                "entry /system/services/vfsd differs from its installed file /system/services/vfsd"
            ),
            "{error}"
        );
        put(&root, "system/services/vfsd", bin("vfsd").as_slice());
        put(&esp, "EFI/seraph/kernel", bin("stale kernel").as_slice());
        pack(&image, &esp, &root, &dir.join("data"));
        let error = format!("{:#}", esp_copies(&image).unwrap_err());
        assert!(error.contains("/EFI/seraph/kernel differs"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    // Defect caught: a pack's check passing a volume the independent reader refuses (fsck.fat
    // not run on every partition, or its failure taken for a pass).
    #[test]
    fn an_image_with_a_volume_fsck_refuses_is_refused()
    {
        let dir = scratch("fsck");
        let (_, _, image) = fixture(&dir);
        let work = dir.join("work");
        check(&image, None, EspCheck::Copies, Image::Harness, &dir, &work).unwrap();

        // The root partition's boot sector claims clusters of no sectors.
        let mut file = fs::OpenOptions::new().write(true).open(&image).unwrap();
        file.seek(SeekFrom::Start(MIB + 17 * MIB + 13)).unwrap();
        std::io::Write::write_all(&mut file, &[0]).unwrap();
        drop(file);
        let error = format!(
            "{:#}",
            check(&image, None, EspCheck::Skipped, Image::Harness, &dir, &work).unwrap_err()
        );
        assert!(
            error.contains("fsck.fat -n does not pass partition 2"),
            "{error}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // Defect caught: a substituting pack (a refusal image of the signing case) refused for the
    // ESP it writes on purpose, or its volumes and partitions left unchecked.
    #[test]
    fn a_substituted_image_skips_the_esp_check()
    {
        let dir = scratch("substituted");
        let (esp, root, image) = fixture(&dir);
        put(&esp, "EFI/seraph/kernel", bin("tampered kernel").as_slice());
        // The `signing` case's tampered recipe: a body byte that is no UTF-8.
        put(
            &root,
            "system/config/svcmgr/services/timed.svc",
            b"binary = /system/services/timed\n\xff\n",
        );
        pack(&image, &esp, &root, &dir.join("data"));
        let work = dir.join("work");
        check(&image, None, EspCheck::Copies, Image::Harness, &dir, &work).unwrap_err();
        check(&image, None, EspCheck::Skipped, Image::Harness, &dir, &work).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
    // Defect caught: an image holding what its kind does not (a test feature on the default
    // image, a packed program on any image, a recipe starting a program on a services-layer image, anything on the root or data partition of the
    // kernel layer's), or a file no install row places, passing the check; or a recipe judged
    // by its path alone, so a staged copy that starts a program passes on a services-layer
    // image.
    #[test]
    fn an_image_holding_what_its_kind_does_not_is_refused()
    {
        let dir = scratch("kinds");
        let (esp, root, image) = fixture(&dir);
        let data = dir.join("data");
        contents(&image, Image::Harness).unwrap();
        contents(&image, Image::Services).unwrap();
        let error = format!("{:#}", contents(&image, Image::Default).unwrap_err());
        assert!(
            error.contains("/system/tests/ktest, a test feature of the Kernel layer")
                && error.contains("/system/config/bundle/ktest.list"),
            "{error}"
        );
        let error = format!("{:#}", contents(&image, Image::Kernel).unwrap_err());
        assert!(
            error.contains("/system/services/vfsd") && error.contains("/data/owners/notes/a.txt"),
            "{error}"
        );

        put(&root, "programs/shell", bin("shell").as_slice());
        put(
            &root,
            "system/config/svcmgr/services/sessiond.svc",
            b"binary = /system/services/sessiond\nargv = sessiond /programs/shell\n",
        );
        pack(&image, &esp, &root, &data);
        // No image holds a packed file: the programs are held as the base apps' executables.
        for kind in [Image::Harness, Image::Services, Image::Default]
        {
            let error = format!("{:#}", contents(&image, kind).unwrap_err());
            assert!(
                error.contains("/programs/shell, a packed file of the Programs layer"),
                "{error}"
            );
        }
        let error = format!("{:#}", contents(&image, Image::Services).unwrap_err());
        assert!(
            error.contains(
                "/system/config/svcmgr/services/sessiond.svc, a system file of the Programs layer"
            ),
            "{error}"
        );
        fs::remove_file(root.join("programs/shell")).unwrap();
        pack(&image, &esp, &root, &data);
        contents(&image, Image::Harness).unwrap();

        put(&root, "stray/file", b"?");
        pack(&image, &esp, &root, &data);
        let error = format!("{:#}", contents(&image, Image::Harness).unwrap_err());
        assert!(error.contains("stray/file: no install row"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    // Defect caught: the owners' tree on the root partition of the default
    // image, which carries no decoy, passing the check, or the decoy of an
    // image that holds test features refused.
    #[test]
    fn the_owners_tree_on_the_root_partition_is_only_a_decoy()
    {
        let dir = scratch("decoy");
        let (esp, root, image) = fixture(&dir);
        let data = dir.join("data");
        for test_feature in ["system/tests/ktest", "system/config/bundle/ktest.list"]
        {
            fs::remove_file(root.join(test_feature)).unwrap();
        }
        put(&root, "data/machine/log/seraph.log", b"log");
        pack(&image, &esp, &root, &data);
        contents(&image, Image::Default).unwrap();

        put(&root, "data/owners/notes/a.txt", b"data");
        pack(&image, &esp, &root, &data);
        contents(&image, Image::Harness).unwrap();
        contents(&image, Image::Services).unwrap();
        let error = format!("{:#}", contents(&image, Image::Default).unwrap_err());
        assert!(
            error.contains("/data/owners/notes/a.txt, owners' storage on the root partition"),
            "{error}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // Defect caught: a default image publishing a no-authority twin (`pwrmgr.deny`, which is
    // there to be refused) passing the check: a recipe whose `provides` names such a twin
    // entry judged a system file.
    #[test]
    fn a_default_image_publishing_a_deny_twin_is_refused()
    {
        let dir = scratch("deny");
        let (esp, root, image) = fixture(&dir);
        let data = dir.join("data");
        for test_feature in ["system/tests/ktest", "system/config/bundle/ktest.list"]
        {
            fs::remove_file(root.join(test_feature)).unwrap();
        }
        let recipe = "system/config/svcmgr/services/pwrmgr.svc";
        put(
            &root,
            recipe,
            b"binary = /system/services/pwrmgr\nprovides = pwrmgr.shutdown:client+shutdown\n",
        );
        pack(&image, &esp, &root, &data);
        contents(&image, Image::Default).unwrap();

        put(
            &root,
            recipe,
            b"binary = /system/services/pwrmgr\nprovides = pwrmgr.shutdown:client+shutdown pwrmgr.deny:client\n",
        );
        pack(&image, &esp, &root, &data);
        contents(&image, Image::Harness).unwrap();
        let error = format!("{:#}", contents(&image, Image::Default).unwrap_err());
        assert!(
            error.contains(
                "/system/config/svcmgr/services/pwrmgr.svc, a test feature of the Services layer"
            ),
            "{error}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // Defect caught: the ESP of the kernel layer's image, whose root partition holds nothing,
    // refused for lacking installed files to compare, or held to nothing; or a ktest bundle
    // carrying a file above the kernel layer passing.
    #[test]
    fn the_kernel_image_s_esp_is_checked_against_the_sysroot()
    {
        let dir = scratch("kernel");
        let (esp, sysroot, image) = fixture(&dir);
        let empty = dir.join("empty");
        let index = write_indexed(
            &esp.join("EFI/seraph/bootstrap.bundle"),
            &[("init", bin("ktest").as_slice())],
        );
        put(&sysroot, &bundle::INDEX_NAME[1..], &index);
        pack(&image, &esp, &empty, &empty);
        let volumes = Volumes::read(&image, None).unwrap();
        check_contents(&volumes, Image::Kernel).unwrap();
        check_esp_copies(&volumes, Image::Kernel, &sysroot).unwrap();
        check_esp_copies(&volumes, Image::Harness, &sysroot).unwrap_err();

        put(
            &sysroot,
            "system/config/bundle/ktest.list",
            b"init /system/tests/ktest\n/system/services/vfsd\n",
        );
        let index = write_indexed(
            &esp.join("EFI/seraph/bootstrap.bundle"),
            &[
                ("init", bin("ktest").as_slice()),
                ("/system/services/vfsd", bin("vfsd").as_slice()),
            ],
        );
        put(&sysroot, &bundle::INDEX_NAME[1..], &index);
        pack(&image, &esp, &empty, &empty);
        let volumes = Volumes::read(&image, None).unwrap();
        let error = format!(
            "{:#}",
            check_esp_copies(&volumes, Image::Kernel, &sysroot).unwrap_err()
        );
        assert!(
            error.contains(
                "names [\"/system/services/vfsd\"], which no install row places in the kernel"
            ),
            "{error}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// The release check of the image at `image`.
    fn releases(image: &Path) -> Result<()>
    {
        check_releases(&Volumes::read(image, None)?)
    }

    // Defect caught: a pack holding a binary procmgr would refuse at create,
    // or one of an older or newer release than the image's, on the root or
    // the data partition, passing the check; or the kernel, which procmgr
    // does not load, held to the rule.
    #[test]
    fn a_binary_not_declaring_the_image_release_is_refused()
    {
        let dir = scratch("release");
        let (esp, root, image) = fixture(&dir);
        let data = dir.join("data");
        put(
            &root,
            "system/kernel/kernel",
            b"\x7fELF kernel, no executable",
        );
        pack(&image, &esp, &root, &data);
        releases(&image).unwrap();

        let older = crate::release_note::test_binary(
            Arch::Riscv64,
            &[(
                process_abi::NT_SERAPH_RELEASE,
                &crate::release_note::release_desc(crate::release_note::OLDER),
            )],
            b"vfsd",
        );
        put(&root, "system/services/vfsd", &older);
        put(&data, "svctest/bin", b"\x7fELF no executable");
        pack(&image, &esp, &root, &data);
        let error = format!("{:#}", releases(&image).unwrap_err());
        assert!(
            error.contains(&format!(
                "/system/services/vfsd: refused, release {}, older than served, where it must be \
                 release {}",
                crate::release_note::OLDER,
                process_abi::RELEASE
            )) && error.contains("/data/owners/svctest/bin: no executable for its architecture"),
            "{error}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // Defect caught: a release fixture holding a binary its defect does not
    // describe (a whole one, or one broken another way) passing the check, so
    // svctest's refusal phase would test nothing it names; or a fixture broken
    // as listed refused.
    #[test]
    fn a_release_fixture_must_be_broken_as_listed()
    {
        let dir = scratch("fixtures");
        let (esp, root, image) = fixture(&dir);
        let data = dir.join("data");
        let source = bin("spawn-target");
        for fixture in svctest_fixtures::RELEASE_FIXTURES
        {
            let install = &fixture.path[1..];
            let derived =
                crate::release_note::derive(&source, Arch::Riscv64, fixture.defect).unwrap();
            put(&root, install, &derived);
            pack(&image, &esp, &root, &data);
            releases(&image).unwrap();

            put(&root, install, &source);
            pack(&image, &esp, &root, &data);
            let error = format!("{:#}", releases(&image).unwrap_err());
            assert!(
                error.contains(&format!(
                    "{}: release {}, where it must be refused",
                    fixture.path,
                    process_abi::RELEASE
                )),
                "{error}"
            );

            let other = svctest_fixtures::RELEASE_FIXTURES
                .into_iter()
                .find(|f| f.defect != fixture.defect)
                .unwrap();
            let broken = crate::release_note::derive(&source, Arch::Riscv64, other.defect).unwrap();
            put(&root, install, &broken);
            pack(&image, &esp, &root, &data);
            let error = format!("{:#}", releases(&image).unwrap_err());
            assert!(
                error.contains(&format!("{}: refused", fixture.path)),
                "{error}"
            );
            put(&root, install, &derived);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    // Defect caught: a release fixture on the default image, whose procmgr
    // would refuse it at every create of it: its install row not a test
    // feature.
    #[test]
    fn the_default_image_holds_no_release_fixture()
    {
        for fixture in svctest_fixtures::RELEASE_FIXTURES
        {
            let row = layers::install_row(&fixture.path[1..]).unwrap();
            assert!(!Image::Default.holds(row), "{}", fixture.path);
        }
    }

    // Defect caught: a recipe other than sessiond's created with a session
    // creator passing the check, so an image holds a second holder of
    // sessiond's authority; or sessiond's own recipe, or one that sets the
    // flag to `no`, refused.
    #[test]
    fn no_recipe_but_sessiond_s_is_a_session_creator()
    {
        let sessiond = include_str!("../../rootfs/system/config/svcmgr/services/sessiond.svc");
        assert!(
            svcmgr_defs::parse::parse("sessiond", sessiond)
                .unwrap()
                .session_creator
        );
        let other = "binary = /system/tests/fixtures/service-modes\nrestart = on_failure\n\
                     critical = no\nnamespace = none\nsession_creator = yes\n";
        let unset = other.replace("session_creator = yes", "session_creator = no");
        for recipe in [other, unset.as_str()]
        {
            svcmgr_defs::parse::parse("launcher", recipe).unwrap();
        }
        let mut files = BTreeMap::new();
        files.insert(
            "/system/config/svcmgr/services/sessiond.svc".to_owned(),
            sessiond.as_bytes().to_vec(),
        );
        files.insert(
            "/system/config/svcmgr/services/fixture.svc".to_owned(),
            unset.as_bytes().to_vec(),
        );
        check_session_creators(&files).unwrap();
        files.insert(
            "/system/config/svcmgr/tests/launcher.svc".to_owned(),
            other.as_bytes().to_vec(),
        );
        let error = format!("{:#}", check_session_creators(&files).unwrap_err());
        assert!(
            error.contains(
                "/system/config/svcmgr/tests/launcher.svc, a session creator for \
                 /system/tests/fixtures/service-modes"
            ),
            "{error}"
        );
        assert!(!error.contains("sessiond.svc"), "{error}");
        assert!(!error.contains("fixture.svc"), "{error}");

        // Signed as a pack signs the recipes svcmgr reads, each carries a
        // binary trailer the check strips before it parses.
        let dir = crate::signing::testing::scratch("session-creators");
        let signer = crate::signing::testing::signer(&dir, crate::arch::Arch::X86_64);
        let sign = |recipe: &str, name: &str| {
            signer
                .sign(
                    recipe.as_bytes(),
                    objsig::RoleSet::of(&[objsig::Role::Configuration]),
                    name,
                )
                .unwrap()
        };
        let mut recipes = BTreeMap::new();
        for (name, recipe) in [("sessiond", sessiond), ("fixture", unset.as_str())]
        {
            let path = format!("/system/config/svcmgr/services/{name}.svc");
            let bytes = sign(recipe, &path);
            assert!(std::str::from_utf8(&bytes).is_err(), "{path}");
            recipes.insert(path, bytes);
        }
        check_session_creators(&recipes).unwrap();
        let path = "/system/config/svcmgr/services/launcher.svc";
        recipes.insert(path.to_owned(), sign(other, path));
        let error = format!("{:#}", check_session_creators(&recipes).unwrap_err());
        assert!(
            error.contains(&format!("{path}, a session creator for")),
            "{error}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // Defect caught: a recipe in the tree other than sessiond's created with a
    // session creator, which every image that stages it would fail on.
    #[test]
    fn the_tree_s_recipes_hold_no_other_session_creator()
    {
        fn walk(dir: &Path, root: &Path, files: &mut BTreeMap<String, Vec<u8>>)
        {
            for entry in fs::read_dir(dir).unwrap()
            {
                let path = entry.unwrap().path();
                if path.is_dir()
                {
                    walk(&path, root, files);
                }
                else
                {
                    let rel = path.strip_prefix(root).unwrap().to_str().unwrap();
                    files.insert(format!("/{rel}"), fs::read(&path).unwrap());
                }
            }
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../rootfs");
        let mut files = BTreeMap::new();
        walk(&root.join("system/config/svcmgr"), &root, &mut files);
        assert!(files.keys().any(|path| path.ends_with("/sessiond.svc")));
        check_session_creators(&files).unwrap();
    }
}
