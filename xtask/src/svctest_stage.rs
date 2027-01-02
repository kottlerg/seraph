// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/svctest_stage.rs

//! The staging of the services-layer boots: the svctest boot
//! (`cargo xtask mkdisk --svctest <set>`) and the ubench boot
//! (`cargo xtask mkdisk --ubench`). Both stage the services layer
//! ([`stage_services_layer`]): every recipe in `system/config/svcmgr/services/`
//! that names a file of the programs layer (`crate::layers::recipe`) or
//! another services-layer harness is removed, and the terminal's with them;
//! sessiond's svctest recipe is staged over the default one, and the services
//! layer's image profiles, image grants and image policy, from
//! `system/config/sessiond/tests/`, over the image's ([`stage_profiles`]). Most of their sessions are led by
//! the test app `test.seraph.leader` of the fixtures set
//! (`/system/tests/apps/fixtures.set`); `machine-leader`, `machine-excluded`
//! and `machine-unadmitted` name the test statement's machine app
//! `test.seraph.machine`, `job-leader` and `job-leader-sealed` the entry
//! `secret` of `test.seraph.hidden`, and `app-server` and `other-hidden`
//! `test.seraph.server`. A pack of a sysroot
//! so staged writes a services-layer image ([`services_layer`], `crate::layers::Image`), which
//! holds no file of the programs layer, so the image runs no program.
//!
//! The svctest boot then stages svctest's recipe and the fixtures of one
//! named set ([`svctest_fixtures::Set`]) copied from `system/config/svcmgr/tests/`
//! into `system/config/svcmgr/services/`, every other fixture's recipe removed from
//! it; crashd's svctest recipe over the default one, or, for a set that
//! stages no crashd, no crashd recipe; oomd's svctest recipe, whose cooldown
//! is shorter than the default's, over the default one; logdisk's svctest
//! recipe, which rotates at a smaller size, over the default one, or, for a
//! set that stages no writer of the disk beside svctest
//! ([`Set::stages_disk_writers`]), no logdisk recipe and no profile that starts
//! its session at boot ([`drop_boot_sessions`]); pwrmgr's
//! and acpid's test recipes, which publish the no-authority `pwrmgr.deny` and
//! `acpid.deny` the refusal phases resolve and the `pwrmgr.shutdown.test` and
//! `acpid.power.test` svctest seeds, and timed's, which publishes the
//! `timed.test` it seeds, over the default ones; the test
//! class files of `system/config/devmgr/tests/` copied into
//! `system/config/devmgr/classes/`; and the
//! set's record, and its phase selection when it makes one, written into the
//! staged recipe's `env` line, which svctest checks the image against
//! (docs/testing.md § Gating). The ubench boot stages ubench's recipe and
//! removes logdisk's, whose writes would run beside the measurements, and
//! every fixture's, and each staged profile that starts its session at boot,
//! with its image grants, whose session would run beside them
//! ([`drop_boot_sessions`]); it refuses a sysroot an earlier svctest staging left with
//! crashd's or oomd's svctest recipe, which only a re-mirror replaces.
//!
//! The usertest boot (`cargo xtask mkdisk --usertest`, [`stage_usertest`])
//! stages no services layer: usertest is the leader of a sessiond session of
//! the test profile, not a service. It copies sessiond's usertest recipe, which
//! seeds sessiond the test seeds, over the default one; pwrmgr's and acpid's
//! test recipes, which publish `pwrmgr.deny`, `pwrmgr.shutdown.test`,
//! `acpid.deny` and `acpid.power.test`, over the
//! default ones; removes the terminal's recipe; and copies the test profile
//! from `system/config/sessiond/usertest/` into `system/config/profiles/`,
//! which sessiond starts at boot, and its image grants from there into
//! `system/config/grants/`. It refuses a sysroot an earlier svctest or
//! ubench staging left, which only a re-mirror restores.

use std::fs;
use std::path::Path;

use svctest_fixtures::{CRASHD_RECIPE, ENV, Fixture, NONE, PHASES_ENV, Set};

use crate::error::{Context as _, Result, bail};
use crate::layers::{self, Layer};
use crate::signing::{Signer, body_of};
use crate::sysroot::ImageHarness;
use crate::util::step;

crate::argparse::value_enum! {
    /// The fixture set the svctest boot co-stages.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SvctestSet
    {
        /// Every fixture: crasher, crasher-worker, crasher-boot, crasher-once,
        /// initflood, memhog, reserve-creator and stopsrc, as the canonical
        /// svctest cells stage them
        #[value(name = "ci")]
        Ci,
        /// memhog, reserve-creator and stopsrc, as the burn-in svctest cell
        /// stages them
        #[value(name = "burn-in")]
        BurnIn,
        /// No fixture: every fixture phase skips
        #[value(name = "none")]
        None,
        /// No fixture and no crashd, and only the `crash_endpoint` phase runs
        /// after svctest's startup phases: procmgr's crash endpoint with
        /// svctest as the crash service
        #[value(name = "crash-endpoint")]
        CrashEndpoint,
    }
}

impl SvctestSet
{
    /// The set of the fixtures crate.
    pub fn set(self) -> Set
    {
        match self
        {
            SvctestSet::Ci => Set::Ci,
            SvctestSet::BurnIn => Set::BurnIn,
            SvctestSet::None => Set::None,
            SvctestSet::CrashEndpoint => Set::CrashEndpoint,
        }
    }
}

/// The sysroot-relative directory of the test recipes.
const TESTS_DIR: &str = "system/config/svcmgr/tests";
/// The sysroot-relative directory svcmgr starts the recipes of.
const SERVICES_DIR: &str = "system/config/svcmgr/services";
/// The sysroot-relative directory of the test class files.
const TEST_CLASSES_DIR: &str = "system/config/devmgr/tests";
/// The sysroot-relative directory devmgr reads class files from.
const CLASSES_DIR: &str = "system/config/devmgr/classes";
/// svctest's recipe's file name.
const SVCTEST_RECIPE: &str = "svctest.svc";
/// ubench's recipe's file name.
const UBENCH_RECIPE: &str = "ubench.svc";
/// sessiond's recipe's file name, the default's and the svctest one's, which
/// alone publishes `sessiond.deny`.
const SESSIOND_RECIPE: &str = "sessiond.svc";
/// sessiond's recipe in the usertest image, relative to [`TESTS_DIR`], which
/// seeds sessiond the test seeds: a directory of its own, since svcmgr names
/// a recipe's service by its file stem.
const SESSIOND_USERTEST_RECIPE: &str = "usertest/sessiond.svc";
/// The sysroot-relative directory of the usertest image's test profile.
const USERTEST_PROFILE_DIR: &str = "system/config/sessiond/usertest";
/// The test profile's file name, in [`USERTEST_PROFILE_DIR`] and
/// [`PROFILES_DIR`].
const USERTEST_PROFILE: &str = "usertest.profile";
/// The test profile's image grants' file name, in [`USERTEST_PROFILE_DIR`]
/// and [`GRANTS_DIR`].
const USERTEST_GRANTS: &str = "usertest.grants";
/// The sysroot-relative directory of the image grants sessiond reads.
const GRANTS_DIR: &str = "system/config/grants";
/// The suffix of an image grants file's name.
const GRANTS_SUFFIX: &str = ".grants";
/// The sysroot-relative directory of the image profiles sessiond reads.
const PROFILES_DIR: &str = "system/config/profiles";
/// The sysroot-relative directory of the services layer's image profiles and
/// image policy.
const TEST_SESSIOND_DIR: &str = "system/config/sessiond/tests";
/// The sysroot-relative path of the image policy sessiond reads.
const POLICY: &str = "system/config/sessiond/policy.conf";
/// Image policy's file name, the image's and the services layer's.
const POLICY_NAME: &str = "policy.conf";
/// The suffix of an image profile's file name.
const PROFILE_SUFFIX: &str = ".profile";
/// oomd's recipe's file name, the default's and the svctest one's.
const OOMD_RECIPE: &str = "oomd.svc";
/// logdisk's recipe's file name, the default's and the svctest one's.
const LOGDISK_RECIPE: &str = "logdisk.svc";
/// pwrmgr's recipe's file name, the default's and the test one's, which alone
/// publishes `pwrmgr.deny` and `pwrmgr.shutdown.test`.
const PWRMGR_RECIPE: &str = "pwrmgr.svc";
/// acpid's recipe's file name, the default's and the test one's, which alone
/// publishes `acpid.deny` and `acpid.power.test`.
const ACPID_RECIPE: &str = "acpid.svc";
/// timed's recipe's file name, the default's and the svctest one's, which
/// alone publishes `timed.test`.
const TIMED_RECIPE: &str = "timed.svc";
/// The terminal's recipe, which the services-layer staging removes by name:
/// the terminal is exercised in its own boot (the `terminal` case), and in a
/// harness's boot it would open operator sessions beside the phases and write
/// the serial line the verdict is read from. It names no file of the programs
/// layer, so the layer rule alone would keep it.
const TERMINAL_RECIPE: &str = "terminal.svc";
/// The recipes of the services-layer harnesses, one of which, staged, makes
/// a sysroot's image a services-layer image.
const SERVICES_LAYER_HARNESSES: [&str; 2] = [SVCTEST_RECIPE, UBENCH_RECIPE];

/// How the file that stages `harness` ([`ImageHarness::staged`]) comes to be there.
fn staged_by(harness: ImageHarness) -> &'static str
{
    match harness
    {
        ImageHarness::Svctest => "staged by `cargo xtask mkdisk --svctest <set>`",
        ImageHarness::Ubench => "staged by `cargo xtask mkdisk --ubench`",
        ImageHarness::Usertest => "staged by `cargo xtask mkdisk --usertest`",
        // The ktest bundle's init has no recipe, so no staging holds it.
        ImageHarness::Ktest => "booted by `cargo xtask mkdisk --harness ktest`, with no recipe",
    }
}

/// Whether the sysroot at `sysroot` stages a services-layer harness, whose
/// image is a services-layer image (`crate::layers::Image::Services`).
///
/// # Errors
///
/// When its `system/config/svcmgr/services/` holds the recipes of two harnesses
/// svcmgr launches ([`ImageHarness::SUPERVISED`]): an image boots one, so the
/// pack would leave the other's recipe out and the boot would run a harness
/// it was not staged for. The refusal names each recipe and how it is staged.
pub fn services_layer(sysroot: &Path) -> Result<bool>
{
    let services = sysroot.join(SERVICES_DIR);
    let staged: Vec<(&'static str, ImageHarness)> = ImageHarness::SUPERVISED
        .into_iter()
        .filter_map(|harness| harness.staged().map(|path| (path, harness)))
        .filter(|(path, _)| sysroot.join(path).is_file())
        .collect();
    if staged.len() > 1
    {
        let named: Vec<String> = staged
            .iter()
            .map(|(path, harness)| format!("{path} ({})", staged_by(*harness)))
            .collect();
        bail!(
            "{} holds the recipes of {} harnesses, and an image boots one: {}; restore the \
             default staging with `cargo xtask mkdisk` without --repack-only, then stage the \
             one harness the boot runs as named above",
            services.display(),
            staged.len(),
            named.join(", ")
        );
    }
    Ok(staged.first().is_some_and(|(_, harness)| {
        matches!(harness, ImageHarness::Svctest | ImageHarness::Ubench)
    }))
}

/// Stage the usertest boot in `sysroot` (see the module documentation).
///
/// # Errors
///
/// When the services directory holds a services-layer harness's recipe
/// (svctest's or ubench's) from an earlier staging, which only a plain
/// `cargo xtask mkdisk --usertest`, mirroring `rootfs/` first, replaces;
/// when a recipe, the profile or its image grants it stages is missing; or
/// on an I/O failure.
pub fn stage_usertest(sysroot: &Path) -> Result<()>
{
    let services = sysroot.join(SERVICES_DIR);
    for name in SERVICES_LAYER_HARNESSES
    {
        if services.join(name).is_file()
        {
            bail!(
                "{} is a services-layer harness's recipe, left by an earlier staging, which \
                 usertest's image does not hold and `--repack-only` cannot undo: stage usertest \
                 with a plain `cargo xtask mkdisk --usertest`, which mirrors rootfs/ first",
                services.join(name).display()
            );
        }
    }
    let tests = sysroot.join(TESTS_DIR);
    let recipe = tests.join(SESSIOND_USERTEST_RECIPE);
    if !recipe.is_file()
    {
        bail!("no test recipe at {}", recipe.display());
    }
    let profile = sysroot.join(USERTEST_PROFILE_DIR).join(USERTEST_PROFILE);
    if !profile.is_file()
    {
        bail!("no test profile at {}", profile.display());
    }
    let grants = sysroot.join(USERTEST_PROFILE_DIR).join(USERTEST_GRANTS);
    if !grants.is_file()
    {
        bail!("no test profile's image grants at {}", grants.display());
    }
    let to = services.join(SESSIOND_RECIPE);
    fs::copy(&recipe, &to)
        .with_context(|| format!("copying {} -> {}", recipe.display(), to.display()))?;
    copy_recipe(sysroot, PWRMGR_RECIPE)?;
    copy_recipe(sysroot, ACPID_RECIPE)?;
    remove_recipe(sysroot, TERMINAL_RECIPE)?;
    let profiles = sysroot.join(PROFILES_DIR);
    fs::create_dir_all(&profiles).with_context(|| format!("creating {}", profiles.display()))?;
    let to = profiles.join(USERTEST_PROFILE);
    fs::copy(&profile, &to)
        .with_context(|| format!("copying {} -> {}", profile.display(), to.display()))?;
    let granted = sysroot.join(GRANTS_DIR);
    fs::create_dir_all(&granted).with_context(|| format!("creating {}", granted.display()))?;
    let to = granted.join(USERTEST_GRANTS);
    fs::copy(&grants, &to)
        .with_context(|| format!("copying {} -> {}", grants.display(), to.display()))?;
    step("usertest staged");
    Ok(())
}

/// Stage the ubench boot in `sysroot` (see the module documentation).
///
/// # Errors
///
/// When an earlier svctest staging left its crashd or oomd test recipe
/// staged ([`refuse_svctest_recipes`]), as [`stage_services_layer`] fails,
/// when ubench's test recipe is missing, or on an I/O failure.
pub fn stage_ubench(sysroot: &Path) -> Result<()>
{
    refuse_svctest_recipes(sysroot)?;
    stage_services_layer(sysroot)?;
    for fixture in Fixture::ALL
    {
        remove_recipe(sysroot, fixture.recipe())?;
    }
    remove_recipe(sysroot, LOGDISK_RECIPE)?;
    drop_boot_sessions(sysroot)?;
    copy_recipe(sysroot, UBENCH_RECIPE)?;
    step("ubench staged on the services layer");
    Ok(())
}

/// Remove from the staged image profiles each one that starts its session at
/// boot, with its image grants file, whose name is the profile's: sessiond
/// starts such a session after it serves, with a view service and a leader
/// of its own. Their work would run beside ubench's measurements, whose first
/// windows it reaches when sessiond serves late, and vfsd would make their
/// owners' directories on the data partition the `fs-persist` case checks,
/// which a power-off can cut short. A profile that does not
/// decode stays: sessiond refuses it and starts no session of it.
///
/// # Errors
///
/// On an I/O failure.
fn drop_boot_sessions(sysroot: &Path) -> Result<()>
{
    use sessiond_config::profile::{Start, decode};
    let profiles = sysroot.join(PROFILES_DIR);
    let entries =
        fs::read_dir(&profiles).with_context(|| format!("reading {}", profiles.display()))?;
    for entry in entries
    {
        let path = entry
            .with_context(|| format!("reading {}", profiles.display()))?
            .path();
        let Some(name) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(PROFILE_SUFFIX))
        else
        {
            continue;
        };
        if !path.is_file()
        {
            continue;
        }
        let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        if !decode(name.as_bytes(), &bytes).is_ok_and(|profile| profile.start == Start::Boot)
        {
            continue;
        }
        fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        let grants = sysroot
            .join(GRANTS_DIR)
            .join(format!("{name}{GRANTS_SUFFIX}"));
        match fs::remove_file(&grants)
        {
            Ok(()) =>
            {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound =>
            {}
            Err(e) => return Err(e).with_context(|| format!("removing {}", grants.display())),
        }
    }
    Ok(())
}

/// Refuse a ubench staging over an earlier svctest staging that left crashd's
/// or oomd's svctest recipe in place of the default: ubench would measure
/// beside it, and a staging without the re-mirror (`--repack-only`) cannot
/// put the default back, while a plain `cargo xtask mkdisk --ubench` mirrors
/// `rootfs/` first. A recipe is svctest's when its body is the test recipe's.
///
/// # Errors
///
/// When either recipe staged is svctest's, or a staged object's signature
/// trailer cannot be read.
fn refuse_svctest_recipes(sysroot: &Path) -> Result<()>
{
    for name in [CRASHD_RECIPE, OOMD_RECIPE]
    {
        let staged = sysroot.join(SERVICES_DIR).join(name);
        let (Ok(staged_object), Ok(test_object)) = (
            fs::read(&staged),
            fs::read(sysroot.join(TESTS_DIR).join(name)),
        )
        else
        {
            continue;
        };
        let staged_body =
            body_of(&staged_object).with_context(|| format!("reading {}", staged.display()))?;
        if body_of(&test_object).is_ok_and(|test_body| test_body == staged_body)
        {
            bail!(
                "{} is svctest's test recipe, left by an earlier `--svctest` staging, which \
                 ubench would measure beside and `--repack-only` cannot undo: stage ubench with \
                 a plain `cargo xtask mkdisk --ubench`, which mirrors rootfs/ first",
                staged.display()
            );
        }
    }
    Ok(())
}

/// Stage the services layer in `sysroot`: remove each staged recipe that
/// names a file of the programs layer (`crate::layers::installed`), is the
/// terminal's ([`TERMINAL_RECIPE`]) or is a services-layer harness's, stage
/// sessiond's svctest recipe over the default one, and the services layer's
/// profiles and image policy over the image's ([`stage_profiles`]).
///
/// # Errors
///
/// When sessiond's svctest recipe is missing, a staged recipe cannot be read,
/// as [`stage_profiles`] fails, or on an I/O failure.
fn stage_services_layer(sysroot: &Path) -> Result<()>
{
    let services = sysroot.join(SERVICES_DIR);
    let entries =
        fs::read_dir(&services).with_context(|| format!("reading {}", services.display()))?;
    for entry in entries
    {
        let path = entry
            .with_context(|| format!("reading {}", services.display()))?
            .path();
        if path.extension().is_none_or(|e| e != "svc") || !path.is_file()
        {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str())
        else
        {
            bail!("{} has a name that is not UTF-8", path.display());
        };
        let dropped = name == TERMINAL_RECIPE || SERVICES_LAYER_HARNESSES.contains(&name);
        let install = layers::installed(&format!("{SERVICES_DIR}/{name}"), || {
            fs::read(&path).with_context(|| format!("reading {}", path.display()))
        })?;
        if dropped || install.layer == Layer::Programs
        {
            fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
    }
    copy_recipe(sysroot, SESSIOND_RECIPE)?;
    stage_profiles(sysroot)
}

/// Stage the services layer's image profiles, image grants and image
/// policy, from [`TEST_SESSIOND_DIR`], over the image's: every file of
/// [`PROFILES_DIR`] and of [`GRANTS_DIR`] is removed, their indexes with
/// them, which the sign before every pack writes again, each profile and each
/// image grants file of the services layer is copied in, and its image
/// policy is copied over [`POLICY`]. The image's profiles name its programs
/// as leaders, which a services-layer image does not hold.
///
/// # Errors
///
/// When the services layer's image policy, or every profile of it, is
/// missing, or on an I/O failure.
fn stage_profiles(sysroot: &Path) -> Result<()>
{
    let source = sysroot.join(TEST_SESSIOND_DIR);
    let policy = source.join(POLICY_NAME);
    if !policy.is_file()
    {
        bail!("no services-layer image policy at {}", policy.display());
    }
    let profiles = sysroot.join(PROFILES_DIR);
    let granted = sysroot.join(GRANTS_DIR);
    for dir in [&profiles, &granted]
    {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let staged = fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?;
        for entry in staged
        {
            let path = entry
                .with_context(|| format!("reading {}", dir.display()))?
                .path();
            if path.is_file()
            {
                fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
            }
        }
    }
    let mut copied = 0usize;
    let entries = fs::read_dir(&source).with_context(|| format!("reading {}", source.display()))?;
    for entry in entries
    {
        let path = entry
            .with_context(|| format!("reading {}", source.display()))?
            .path();
        let name = path.file_name().and_then(|name| name.to_str());
        let into = match name
        {
            Some(name) if name.ends_with(PROFILE_SUFFIX) => &profiles,
            Some(name) if name.ends_with(GRANTS_SUFFIX) => &granted,
            _ => continue,
        };
        if path.is_file()
        {
            let name = path.file_name().context("a profile has a name")?;
            let dst = into.join(name);
            fs::copy(&path, &dst)
                .with_context(|| format!("copying {} -> {}", path.display(), dst.display()))?;
            if *into == profiles
            {
                copied = copied.saturating_add(1);
            }
        }
    }
    if copied == 0
    {
        bail!("no services-layer profile in {}", source.display());
    }
    let dst = sysroot.join(POLICY);
    fs::copy(&policy, &dst)
        .with_context(|| format!("copying {} -> {}", policy.display(), dst.display()))?;
    Ok(())
}

/// The count of trust files the services layer's image policy lets the
/// test statement's `trust/` directory hold: the one it holds.
const MACHINE_TRUST: u64 = 1;

/// The lines after `machine-config.trust` that let the test statement set
/// machine profiles (`svctest_fixtures::statements::PROFILE_FIELDS`),
/// machine grants and spaces.
const MACHINE_LINES: &str = concat!(
    "machine-config.sections = grants profiles spaces\n",
    "machine-config.profile-fields = clients endpoints leader memory_max preset services_share sets start uses\n"
);

/// Whether `line` of image policy is one of the lines that admit
/// provisioning statements, which [`write_machine_admit`] writes.
fn is_admit_line(line: &str) -> bool
{
    use sessiond_config::policy::{
        MACHINE_CONFIG_KEY, MACHINE_PROFILE_FIELDS_KEY, MACHINE_SECTIONS_KEY, MACHINE_TRUST_KEY,
        OWNER_TRUST_KEY,
    };
    line.split_once('=').is_some_and(|(key, _)| {
        [
            MACHINE_CONFIG_KEY,
            MACHINE_TRUST_KEY,
            OWNER_TRUST_KEY,
            MACHINE_SECTIONS_KEY,
            MACHINE_PROFILE_FIELDS_KEY,
        ]
        .contains(&key.trim())
    })
}

/// In a sysroot that stages the svctest boot, write into its image policy,
/// the services layer's ([`stage_profiles`]), the lines that admit the test
/// statement (`svctest_fixtures::statements`) when the pack writes it
/// (`crate::apps::statements::writes_statements`): `machine-config = admit
/// local` and the pin of the build's root (`Signer::root_pin`), which signs
/// the statement, so a statement the machine local test root signs is
/// admitted too, once [`stage_machine_local_request`]'s request enrols it;
/// `machine-config.trust` [`MACHINE_TRUST`], and the
/// `grants`, `profiles` and `spaces` sections with the profile fields its
/// machine profiles may set ([`MACHINE_LINES`]); and beside it image
/// policy's grants ceiling (`svctest_fixtures::statements::GRANTS_CEILING`)
/// at [`CEILING`] and the image's spaces file
/// (`svctest_fixtures::statements::IMAGE_SPACES`) at [`SPACES`]. Lines of
/// those keys an earlier sign wrote are dropped first, and the two files
/// removed, so a sysroot whose pack writes no statement admits none. Called by the sign before it signs the
/// configuration trees; a policy whose body already holds those lines, or a
/// ceiling whose body is the text, is left as it is. The services layer's
/// policy in the tree carries no such line, since the pin is the build
/// identity's.
///
/// # Errors
///
/// Those of [`Signer::root_pin`]; when the policy cannot be read or
/// written, or is not UTF-8.
pub(crate) fn write_machine_admit(sysroot: &Path, signer: &Signer) -> Result<()>
{
    use std::fmt::Write as _;

    use sessiond_config::policy::{ADMIT, LOCAL, MACHINE_CONFIG_KEY, MACHINE_TRUST_KEY};
    let path = sysroot.join(POLICY);
    if !stages_svctest(sysroot) || !path.is_file()
    {
        return Ok(());
    }
    let object = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let body = body_of(&object)?;
    let held =
        std::str::from_utf8(body).with_context(|| format!("{} is not UTF-8", path.display()))?;
    let mut text: String = held
        .lines()
        .filter(|line| !is_admit_line(line))
        .flat_map(|line| [line, "\n"])
        .collect();
    let admits = crate::apps::statements::writes_statements(signer, sysroot);
    if admits
    {
        let pin = crate::signing::store::hex(&signer.root_pin()?);
        let _ = write!(
            text,
            "{MACHINE_CONFIG_KEY} = {ADMIT} {LOCAL} {pin}\n{MACHINE_TRUST_KEY} = {MACHINE_TRUST}\n{MACHINE_LINES}"
        );
    }
    if text.as_bytes() != body
    {
        fs::write(&path, text).with_context(|| format!("writing {}", path.display()))?;
    }
    write_beside(
        sysroot,
        CEILING,
        admits.then_some(svctest_fixtures::statements::GRANTS_CEILING),
    )?;
    write_beside(
        sysroot,
        SPACES,
        admits.then_some(svctest_fixtures::statements::IMAGE_SPACES),
    )
}

/// Whether the sysroot at `sysroot` stages the svctest boot: svctest's recipe
/// is staged.
fn stages_svctest(sysroot: &Path) -> bool
{
    ImageHarness::Svctest
        .staged()
        .is_some_and(|recipe| sysroot.join(recipe).is_file())
}

/// Stage in the sysroot's ESP the trust request svctest's image carries
/// (`crate::signing::request::machine_local_test`), which enrols the machine
/// local test root marked `MACHINE_LOCAL`, so the image's policy's
/// `admit local` ([`write_machine_admit`]) resolves to it and svctest's
/// `procmgr_trust` phase opens a statement it signs. `cargo xtask mkdisk
/// --svctest` calls it once svctest is staged; a request of that kind already
/// staged is replaced, by the current identity's. Nothing is staged when the
/// identity holds no machine test root, and then no statement is written.
/// Every pack of a sysroot that does not stage svctest clears it again
/// ([`clear_machine_local_request`]).
///
/// # Errors
///
/// When another trust request is staged, which the image would carry in its
/// place: `cargo xtask trust-request --clear` removes it; those of
/// `crate::signing::Signer::open` and of the request's build; on an I/O
/// failure.
pub fn stage_machine_local_request(
    ctx: &crate::context::Context,
    arch: crate::arch::Arch,
) -> Result<()>
{
    stage_request_of(ctx, &Signer::open(ctx, arch)?)
}

/// [`stage_machine_local_request`] with the request `signer` makes.
fn stage_request_of(ctx: &crate::context::Context, signer: &Signer) -> Result<()>
{
    use crate::signing::request;
    let staged = read_staged_request(ctx)?;
    if let Some(bytes) = &staged
        && !request::is_machine_local_test(bytes)
    {
        bail!(
            "{} holds a trust request that is not svctest's, which svctest's image would carry              in place of the one that enrols the machine local test root: remove it with              `cargo xtask trust-request --clear`, then stage svctest again",
            request::staged_path(ctx).display()
        );
    }
    match request::machine_local_test(signer)?
    {
        Some(bytes) if staged.as_deref() != Some(bytes.as_slice()) =>
        {
            let path = request::stage(ctx, &bytes)?;
            step(&format!(
                "svctest: {} staged, enrolling the machine local test root",
                path.display()
            ));
        }
        Some(_) =>
        {}
        None => request::clear(ctx)?,
    }
    Ok(())
}

/// In a sysroot that does not stage the svctest boot, clear the trust request
/// [`stage_machine_local_request`] staged, so no other image carries it; any
/// other staged request is left as it is. Called by every pack before it signs
/// (`crate::disk`).
///
/// # Errors
///
/// On an I/O failure.
pub fn clear_machine_local_request(ctx: &crate::context::Context) -> Result<()>
{
    use crate::signing::request;
    if stages_svctest(&ctx.sysroot)
    {
        return Ok(());
    }
    match read_staged_request(ctx)?
    {
        Some(bytes) if request::is_machine_local_test(&bytes) =>
        {
            request::clear(ctx)?;
            step("svctest's trust request cleared: the image stages no svctest");
            Ok(())
        }
        _ => Ok(()),
    }
}

/// The trust request staged in the sysroot's ESP; `None` when none is.
///
/// # Errors
///
/// On an I/O failure other than the file's absence.
fn read_staged_request(ctx: &crate::context::Context) -> Result<Option<Vec<u8>>>
{
    let path = crate::signing::request::staged_path(ctx);
    match fs::read(&path)
    {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// The sysroot-relative path of image policy's grants ceiling
/// (`sessiond_config::MACHINE_GRANTS_PATH`).
const CEILING: &str = "system/config/sessiond/machine.grants";

/// The sysroot-relative path of the image's spaces file
/// (`sessiond_config::SPACES_PATH`).
const SPACES: &str = "system/config/sessiond/spaces.conf";

/// Write the configuration file `text` at the sysroot-relative path `file`
/// in the sysroot at `sysroot`, unless the file's body already is `text`;
/// with no text, remove the file.
///
/// # Errors
///
/// When the file cannot be read, written or removed.
fn write_beside(sysroot: &Path, file: &str, text: Option<&str>) -> Result<()>
{
    let path = sysroot.join(file);
    let Some(text) = text
    else
    {
        return match fs::remove_file(&path)
        {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("removing {}", path.display())),
        };
    };
    let held = match fs::read(&path)
    {
        Ok(object) => body_of(&object)?.to_vec(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    if held != text.as_bytes()
    {
        fs::write(&path, text).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}

/// Copy the test recipe `name` from [`TESTS_DIR`] into [`SERVICES_DIR`].
///
/// # Errors
///
/// When the test recipe is missing, or on an I/O failure.
fn copy_recipe(sysroot: &Path, name: &str) -> Result<()>
{
    let source = sysroot.join(TESTS_DIR).join(name);
    if !source.is_file()
    {
        bail!("no test recipe at {}", source.display());
    }
    let staged = sysroot.join(SERVICES_DIR).join(name);
    fs::copy(&source, &staged)
        .with_context(|| format!("copying {} -> {}", source.display(), staged.display()))?;
    Ok(())
}

/// Remove the staged recipe `name` from [`SERVICES_DIR`], when staged.
///
/// # Errors
///
/// On an I/O failure other than the recipe's absence.
fn remove_recipe(sysroot: &Path, name: &str) -> Result<()>
{
    let staged = sysroot.join(SERVICES_DIR).join(name);
    match fs::remove_file(&staged)
    {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", staged.display())),
    }
}

/// Stage the svctest boot of `set` in `sysroot` (see the module
/// documentation). The staged recipe is written unsigned, for the sign that
/// precedes every pack.
///
/// # Errors
///
/// When a recipe the set needs or a test class directory is missing, when
/// svctest's recipe carries no single `env` line or already a record, and
/// as [`stage_services_layer`] fails, or on an I/O failure.
pub fn stage(sysroot: &Path, set: Set) -> Result<()>
{
    stage_services_layer(sysroot)?;
    let tests = sysroot.join(TESTS_DIR);
    for fixture in Fixture::ALL
    {
        if set.fixtures().contains(&fixture)
        {
            if !tests.join(fixture.recipe()).is_file()
            {
                bail!(
                    "the {} set's fixture {} has no recipe at {}",
                    set.name(),
                    fixture.name(),
                    tests.join(fixture.recipe()).display()
                );
            }
            copy_recipe(sysroot, fixture.recipe())?;
        }
        else
        {
            remove_recipe(sysroot, fixture.recipe())?;
        }
    }
    if set.stages_crashd()
    {
        copy_recipe(sysroot, CRASHD_RECIPE)?;
    }
    else
    {
        remove_recipe(sysroot, CRASHD_RECIPE)?;
    }
    copy_recipe(sysroot, OOMD_RECIPE)?;
    if set.stages_disk_writers()
    {
        copy_recipe(sysroot, LOGDISK_RECIPE)?;
    }
    else
    {
        remove_recipe(sysroot, LOGDISK_RECIPE)?;
        drop_boot_sessions(sysroot)?;
    }
    copy_recipe(sysroot, PWRMGR_RECIPE)?;
    copy_recipe(sysroot, ACPID_RECIPE)?;
    copy_recipe(sysroot, TIMED_RECIPE)?;

    let source = tests.join(SVCTEST_RECIPE);
    let object = fs::read(&source).with_context(|| format!("reading {}", source.display()))?;
    let body = body_of(&object).with_context(|| format!("reading {}", source.display()))?;
    let text =
        std::str::from_utf8(body).with_context(|| format!("{} is not UTF-8", source.display()))?;
    let mut pairs = vec![(ENV, record(set))];
    if let Some(phases) = set.phases()
    {
        pairs.push((PHASES_ENV, phases.to_owned()));
    }
    let recipe = with_env(text, &pairs).with_context(|| format!("staging {}", source.display()))?;
    let staged = sysroot.join(SERVICES_DIR).join(SVCTEST_RECIPE);
    fs::write(&staged, recipe).with_context(|| format!("writing {}", staged.display()))?;

    let class_dir = sysroot.join(TEST_CLASSES_DIR);
    let classes = sysroot.join(CLASSES_DIR);
    let entries =
        fs::read_dir(&class_dir).with_context(|| format!("reading {}", class_dir.display()))?;
    for entry in entries
    {
        let source = entry
            .with_context(|| format!("reading {}", class_dir.display()))?
            .path();
        if source.extension().is_some_and(|e| e == "class") && source.is_file()
        {
            let name = source.file_name().context("a class file has a name")?;
            let dst = classes.join(name);
            fs::copy(&source, &dst)
                .with_context(|| format!("copying {} -> {}", source.display(), dst.display()))?;
        }
    }
    step(&format!(
        "svctest staged on the services layer with the {} fixture set ({})",
        set.name(),
        pairs
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(" ")
    ));
    Ok(())
}

/// The record of `set` svctest parses (`svctest_fixtures::Declared::parse`):
/// its fixtures' names separated by commas, or [`NONE`].
fn record(set: Set) -> String
{
    if set.fixtures().is_empty()
    {
        return NONE.to_owned();
    }
    set.fixtures()
        .iter()
        .map(|f| f.name())
        .collect::<Vec<_>>()
        .join(",")
}

/// The recipe text `recipe` with each `<key>=<value>` of `pairs` appended to
/// its `env` line, in order.
///
/// # Errors
///
/// When the recipe has no `env` line or several, or its `env` line already
/// sets a key of `pairs`.
fn with_env(recipe: &str, pairs: &[(&str, String)]) -> Result<String>
{
    let is_env = |line: &str| {
        line.split_once('=')
            .is_some_and(|(key, _)| key.trim() == "env")
    };
    let count = recipe.lines().filter(|line| is_env(line)).count();
    if count != 1
    {
        bail!("the recipe has {count} env lines, not one");
    }
    let mut out = String::with_capacity(recipe.len());
    for line in recipe.split_inclusive('\n')
    {
        let (text, end) = line
            .strip_suffix('\n')
            .map_or((line, ""), |text| (text, "\n"));
        if is_env(text)
        {
            let value = text.split_once('=').map_or("", |(_, value)| value);
            for (key, _) in pairs
            {
                let set_already = value
                    .split_whitespace()
                    .any(|pair| pair.split_once('=').is_some_and(|(k, _)| k == *key));
                if set_already
                {
                    bail!("the recipe's env line already sets {key}");
                }
            }
            out.push_str(text.trim_end());
            for (key, value) in pairs
            {
                out.push(' ');
                out.push_str(key);
                out.push('=');
                out.push_str(value);
            }
        }
        else
        {
            out.push_str(text);
        }
        out.push_str(end);
    }
    Ok(out)
}

#[cfg(test)]
mod tests
{
    use std::path::PathBuf;

    use svctest_fixtures::Declared;

    use super::*;

    fn scratch(tag: &str) -> PathBuf
    {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "seraph-svctest-stage-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// A sysroot holding every fixture's test recipe, svctest's, ubench's,
    /// crashd's, oomd's and sessiond's, one test class file, and the services
    /// and classes directories; the services directory holds a default
    /// crashd, oomd and sessiond, the terminal's recipe and another
    /// service's.
    fn sysroot(tag: &str) -> PathBuf
    {
        let root = scratch(tag);
        let tests = root.join(TESTS_DIR);
        fs::create_dir_all(&tests).unwrap();
        for fixture in Fixture::ALL
        {
            fs::write(tests.join(fixture.recipe()), fixture.name()).unwrap();
        }
        fs::write(
            tests.join(SVCTEST_RECIPE),
            "# svctest\nbinary = /system/tests/svctest\nenv       = SERAPH_TEST=1\nrestart = never\n",
        )
        .unwrap();
        fs::write(tests.join(UBENCH_RECIPE), "binary = /system/tests/ubench\n").unwrap();
        fs::write(tests.join(CRASHD_RECIPE), "test crashd").unwrap();
        fs::write(tests.join(SESSIOND_RECIPE), "test sessiond").unwrap();
        fs::create_dir_all(tests.join("usertest")).unwrap();
        fs::write(tests.join(SESSIOND_USERTEST_RECIPE), "usertest sessiond").unwrap();
        let usertest = root.join(USERTEST_PROFILE_DIR);
        fs::create_dir_all(&usertest).unwrap();
        fs::write(
            usertest.join(USERTEST_PROFILE),
            "leader = app test.seraph.usertest usertest\nsets = /system/tests/apps/programs/usertest.set\n",
        )
        .unwrap();
        fs::write(usertest.join(USERTEST_GRANTS), "grant = a.b c files\n").unwrap();
        fs::write(tests.join(OOMD_RECIPE), "test oomd").unwrap();
        fs::write(tests.join(LOGDISK_RECIPE), "test logdisk").unwrap();
        fs::write(tests.join(PWRMGR_RECIPE), "test pwrmgr").unwrap();
        fs::write(tests.join(ACPID_RECIPE), "test acpid").unwrap();
        fs::write(tests.join(TIMED_RECIPE), "test timed").unwrap();
        let services = root.join(SERVICES_DIR);
        fs::create_dir_all(&services).unwrap();
        fs::write(
            services.join(CRASHD_RECIPE),
            "binary = /system/services/crashd\n",
        )
        .unwrap();
        fs::write(
            services.join(OOMD_RECIPE),
            "binary = /system/services/oomd\n",
        )
        .unwrap();
        fs::write(
            services.join(LOGDISK_RECIPE),
            "binary = /system/services/logdisk\n",
        )
        .unwrap();
        fs::write(
            services.join(SESSIOND_RECIPE),
            "binary = /system/services/sessiond\n",
        )
        .unwrap();
        fs::write(
            services.join(TERMINAL_RECIPE),
            "binary    = /system/services/terminal\n",
        )
        .unwrap();
        fs::write(
            services.join(TIMED_RECIPE),
            "binary = /system/services/timed\n",
        )
        .unwrap();
        fs::create_dir_all(root.join(TEST_CLASSES_DIR)).unwrap();
        fs::write(root.join(TEST_CLASSES_DIR).join("test-dma.class"), "dma").unwrap();
        fs::create_dir_all(root.join(CLASSES_DIR)).unwrap();
        let profiles = root.join(PROFILES_DIR);
        fs::create_dir_all(&profiles).unwrap();
        fs::write(
            profiles.join("console.profile"),
            "leader = app seraph.shell shell\nsets = /system/config/apps.set\n",
        )
        .unwrap();
        fs::write(profiles.join("index"), "an earlier index").unwrap();
        let test_sessiond = root.join(TEST_SESSIOND_DIR);
        fs::create_dir_all(&test_sessiond).unwrap();
        fs::write(root.join(POLICY), "interface.console = console\n").unwrap();
        fs::write(test_sessiond.join(POLICY_NAME), "test policy").unwrap();
        for name in ["operator.profile", "server.profile", "server.grants"]
        {
            fs::write(test_sessiond.join(name), name).unwrap();
        }
        let granted = root.join(GRANTS_DIR);
        fs::create_dir_all(&granted).unwrap();
        fs::write(granted.join("console.grants"), "grant = a.b c files\n").unwrap();
        root
    }

    /// Put two test profiles with their grants in `root`: `booted`, which starts
    /// its session at boot, and `asked`, which does not.
    fn plant_sessions(root: &Path)
    {
        let tests = root.join(TEST_SESSIOND_DIR);
        let profile = |start: &str| {
            format!(
                "leader = app test.seraph.leader leader\nsets = /system/tests/apps/fixtures.set\nstart = {start}\n"
            )
        };
        fs::write(tests.join("booted.profile"), profile("boot")).unwrap();
        fs::write(tests.join("booted.grants"), "grants").unwrap();
        fs::write(tests.join("asked.profile"), profile("open")).unwrap();
        fs::write(tests.join("asked.grants"), "grants").unwrap();
    }

    /// The names of the files staged in [`PROFILES_DIR`], sorted.
    fn staged_profiles(root: &Path) -> Vec<String>
    {
        let mut names: Vec<String> = fs::read_dir(root.join(PROFILES_DIR))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort_unstable();
        names
    }

    /// The value of `key` the staged svctest recipe's `env` line carries.
    fn staged_env(root: &Path, key: &str) -> Option<String>
    {
        let recipe = fs::read_to_string(root.join(SERVICES_DIR).join(SVCTEST_RECIPE)).unwrap();
        let prefix = format!("{key}=");
        recipe
            .split_whitespace()
            .find_map(|pair| pair.strip_prefix(prefix.as_str()))
            .map(str::to_owned)
    }

    /// The staged recipe `name`, when staged.
    fn staged(root: &Path, name: &str) -> Option<String>
    {
        fs::read_to_string(root.join(SERVICES_DIR).join(name)).ok()
    }

    // Defect caught: a staging that co-stages another set than it records, or
    // keeps a fixture an earlier staging of another set left, so svctest's
    // record and the image disagree; or one that stages crashd for the set
    // that selects the crash_endpoint phase, or none for a set of every phase;
    // or one that leaves oomd's default recipe, whose cooldown svctest's oomd
    // phases would wait out, or logdisk's, whose files the logdisk phase would
    // fill too slowly to see a rotation; or one that leaves logdisk writing the
    // root partition, or a boot session whose owner's directories vfsd makes on
    // the data partition, which the host checks after an fs-persist boot; or one
    // that drops the boot sessions svctest's session phases drive.
    #[test]
    fn each_set_stages_exactly_its_fixtures_and_crashd_and_records_them()
    {
        for set in Set::ALL
        {
            let root = sysroot(set.name());
            let services = root.join(SERVICES_DIR);
            // An earlier staging of every fixture.
            for fixture in Fixture::ALL
            {
                fs::write(services.join(fixture.recipe()), "earlier").unwrap();
            }
            fs::write(services.join(LOGDISK_RECIPE), "default logdisk").unwrap();
            plant_sessions(&root);
            stage(&root, set).unwrap();
            for fixture in Fixture::ALL
            {
                let want = set
                    .fixtures()
                    .contains(&fixture)
                    .then(|| fixture.name().to_owned());
                assert_eq!(staged(&root, fixture.recipe()), want, "{set:?} {fixture:?}");
            }
            let record = staged_env(&root, ENV).unwrap();
            assert_eq!(
                Declared::parse(&record).unwrap(),
                Declared::of(set.fixtures()),
                "{set:?}: {record}"
            );
            assert_eq!(
                staged_env(&root, PHASES_ENV).as_deref(),
                set.phases(),
                "{set:?}"
            );
            assert_eq!(
                staged(&root, CRASHD_RECIPE).as_deref(),
                set.stages_crashd().then_some("test crashd"),
                "{set:?}"
            );
            assert_eq!(
                staged(&root, OOMD_RECIPE).as_deref(),
                Some("test oomd"),
                "{set:?}"
            );
            assert_eq!(
                staged(&root, LOGDISK_RECIPE).as_deref(),
                (set != Set::FsPersist).then_some("test logdisk"),
                "{set:?}"
            );
            let booted = set != Set::FsPersist;
            let profiles = staged_profiles(&root);
            assert_eq!(
                profiles.contains(&"booted.profile".to_string()),
                booted,
                "{set:?}"
            );
            assert!(profiles.contains(&"asked.profile".to_string()), "{set:?}");
            let grants = root.join(GRANTS_DIR);
            assert_eq!(grants.join("booted.grants").exists(), booted, "{set:?}");
            assert!(grants.join("asked.grants").exists(), "{set:?}");
            assert_eq!(
                staged(&root, PWRMGR_RECIPE).as_deref(),
                Some("test pwrmgr"),
                "{set:?}"
            );
            assert_eq!(
                staged(&root, ACPID_RECIPE).as_deref(),
                Some("test acpid"),
                "{set:?}"
            );
            assert_eq!(
                staged(&root, TIMED_RECIPE).as_deref(),
                Some("test timed"),
                "{set:?}"
            );
            assert_eq!(
                fs::read_to_string(root.join(CLASSES_DIR).join("test-dma.class")).unwrap(),
                "dma"
            );
            let recipe = staged(&root, SVCTEST_RECIPE).unwrap();
            assert!(
                recipe.starts_with("# svctest\nbinary = /system/tests/svctest\n")
                    && recipe.ends_with("\nrestart = never\n"),
                "{recipe}"
            );
            fs::remove_dir_all(&root).unwrap();
        }
    }

    // Defect caught: a services-layer boot that still starts a program (a
    // hand-staged usertest, a service handed a program in its argv) or the
    // terminal, keeps the image's profiles, whose leaders are programs, or
    // their image grants, or its image policy, or the profiles index of an
    // earlier staging, or stages no image grants of its own, or keeps the other
    // services-layer harness of an earlier staging; a ubench boot that keeps
    // logdisk writing beside its measurements; a service removed because
    // its path shares a prefix with the programs layer's; or a sysroot so
    // staged whose pack keeps the programs layer.
    #[test]
    fn the_services_layer_runs_no_program()
    {
        for ubench in [false, true]
        {
            let root = sysroot(
                if ubench
                {
                    "layer-ubench"
                }
                else
                {
                    "layer-svctest"
                },
            );
            fs::write(
                root.join(ImageHarness::Usertest.staged().unwrap()),
                "leader = app test.seraph.usertest usertest\nsets = /system/tests/apps/programs/usertest.set\n",
            )
            .unwrap();
            fs::write(
                root.join(SERVICES_DIR).join("launcher.svc"),
                "binary = /system/services/launcher\nargv = launcher /programs/shell\n",
            )
            .unwrap();
            fs::write(
                root.join(SERVICES_DIR).join("near.svc"),
                "binary = /system/services/programsd\n# argv = near /programs/shell\n",
            )
            .unwrap();
            let earlier = if ubench
            {
                SVCTEST_RECIPE
            }
            else
            {
                UBENCH_RECIPE
            };
            fs::write(root.join(SERVICES_DIR).join(earlier), "an earlier staging").unwrap();
            // usertest's profile and an earlier harness's recipe: the staging
            // below leaves one.
            services_layer(&root).unwrap_err();
            if ubench
            {
                stage_ubench(&root).unwrap();
            }
            else
            {
                stage(&root, Set::Ci).unwrap();
            }
            assert_eq!(staged(&root, TERMINAL_RECIPE), None);
            assert!(!root.join(ImageHarness::Usertest.staged().unwrap()).exists());
            assert_eq!(staged(&root, "launcher.svc"), None);
            assert!(staged(&root, "near.svc").is_some());
            assert_eq!(
                staged(&root, SESSIOND_RECIPE).as_deref(),
                Some("test sessiond")
            );
            assert_eq!(
                staged_profiles(&root),
                ["operator.profile", "server.profile"]
            );
            assert_eq!(
                fs::read_to_string(root.join(PROFILES_DIR).join("server.profile")).unwrap(),
                "server.profile"
            );
            let granted: Vec<_> = fs::read_dir(root.join(GRANTS_DIR))
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(granted, ["server.grants"]);
            assert_eq!(
                fs::read_to_string(root.join(POLICY)).unwrap(),
                "test policy"
            );
            assert!(staged(&root, TIMED_RECIPE).is_some());
            assert_eq!(staged(&root, SVCTEST_RECIPE).is_some(), !ubench);
            assert_eq!(staged(&root, UBENCH_RECIPE).is_some(), ubench);
            assert_eq!(
                staged(&root, LOGDISK_RECIPE).as_deref(),
                (!ubench).then_some("test logdisk")
            );
            assert!(services_layer(&root).unwrap());
            fs::remove_dir_all(&root).unwrap();
        }
        let root = sysroot("layer-default");
        assert!(!services_layer(&root).unwrap());
        fs::remove_dir_all(&root).unwrap();
    }

    // Defect caught: a ubench staging over an earlier svctest staging
    // keeping that staging's fixtures (crasher faulting on every spawn) or its
    // crashd and oomd test recipes beside the measurements.
    #[test]
    fn a_ubench_staging_drops_svctest_s_fixtures_and_refuses_its_recipes()
    {
        let root = sysroot("ubench-over-svctest");
        for fixture in Fixture::ALL
        {
            copy_recipe(&root, fixture.recipe()).unwrap();
        }
        stage_ubench(&root).unwrap();
        for fixture in Fixture::ALL
        {
            assert_eq!(staged(&root, fixture.recipe()), None, "{}", fixture.name());
        }
        fs::remove_dir_all(&root).unwrap();
        for name in [CRASHD_RECIPE, OOMD_RECIPE]
        {
            let root = sysroot("ubench-over-svctest-recipe");
            copy_recipe(&root, name).unwrap();
            let refused = stage_ubench(&root).unwrap_err().to_string();
            assert!(
                refused.contains("plain `cargo xtask mkdisk --ubench`"),
                "{refused}"
            );
            fs::remove_dir_all(&root).unwrap();
        }
    }

    // Defect caught: a ubench image starting the services layer's boot
    // sessions, whose view services and leaders ran inside the first
    // measurement windows.
    #[test]
    fn a_ubench_staging_drops_the_boot_sessions_and_their_grants()
    {
        let root = sysroot("ubench-boot-sessions");
        plant_sessions(&root);
        stage_ubench(&root).unwrap();
        let profiles = staged_profiles(&root);
        assert!(
            !profiles.contains(&"booted.profile".to_string()),
            "{profiles:?}"
        );
        assert!(
            profiles.contains(&"asked.profile".to_string()),
            "{profiles:?}"
        );
        // A profile that does not decode starts no session, so it stays.
        assert!(
            profiles.contains(&"server.profile".to_string()),
            "{profiles:?}"
        );
        assert!(!root.join(GRANTS_DIR).join("booted.grants").exists());
        assert!(root.join(GRANTS_DIR).join("asked.grants").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    // Defect caught: a hand-staged usertest profile beside an earlier
    // staging's svctest recipe packed a services-layer image without it, and
    // the boot ran svctest in its place.
    #[test]
    fn a_staging_of_two_harnesses_is_refused_naming_both()
    {
        for (i, pair) in [
            [ImageHarness::Svctest, ImageHarness::Usertest],
            [ImageHarness::Usertest, ImageHarness::Ubench],
            [ImageHarness::Svctest, ImageHarness::Ubench],
        ]
        .iter()
        .enumerate()
        {
            let root = sysroot(&format!("two-harnesses-{i}"));
            for harness in pair
            {
                let path = root.join(harness.staged().unwrap());
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, "a harness").unwrap();
            }
            let text = format!("{:#}", services_layer(&root).unwrap_err());
            for harness in pair
            {
                let path = harness.staged().unwrap();
                let how = staged_by(*harness);
                assert!(text.contains(&format!("{path} ({how})")), "{text}");
            }
            fs::remove_dir_all(&root).unwrap();
        }
        // usertest's profile alone makes no services-layer image.
        let root = sysroot("one-harness");
        fs::write(
            root.join(ImageHarness::Usertest.staged().unwrap()),
            "a harness",
        )
        .unwrap();
        assert!(!services_layer(&root).unwrap());
        fs::remove_dir_all(&root).unwrap();
    }

    // Defect caught: a usertest staging that leaves the default sessiond (no
    // test seeds), the default pwrmgr and acpid (no twins), the terminal (which
    // would open sessions beside the leader), or no profile, so the boot runs
    // no usertest, or no image grants, so its checks of granted asks are
    // referred.
    #[test]
    fn the_usertest_staging_stages_its_recipes_and_profile_and_drops_the_terminal()
    {
        let root = sysroot("usertest");
        stage_usertest(&root).unwrap();
        assert_eq!(
            staged(&root, SESSIOND_RECIPE).as_deref(),
            Some("usertest sessiond")
        );
        assert_eq!(staged(&root, PWRMGR_RECIPE).as_deref(), Some("test pwrmgr"));
        assert_eq!(staged(&root, ACPID_RECIPE).as_deref(), Some("test acpid"));
        assert_eq!(staged(&root, TERMINAL_RECIPE), None);
        assert!(staged(&root, TIMED_RECIPE).is_some());
        assert_eq!(
            fs::read_to_string(root.join(ImageHarness::Usertest.staged().unwrap())).unwrap(),
            "leader = app test.seraph.usertest usertest\nsets = /system/tests/apps/programs/usertest.set\n"
        );
        assert_eq!(
            fs::read_to_string(root.join(GRANTS_DIR).join(USERTEST_GRANTS)).unwrap(),
            "grant = a.b c files\n"
        );
        assert_eq!(staged(&root, SVCTEST_RECIPE), None);
        assert!(!services_layer(&root).unwrap());
        fs::remove_dir_all(&root).unwrap();

        let root = sysroot("usertest-missing");
        fs::remove_file(root.join(TESTS_DIR).join(SESSIOND_USERTEST_RECIPE)).unwrap();
        let error = format!("{:#}", stage_usertest(&root).unwrap_err());
        assert!(error.contains(SESSIOND_USERTEST_RECIPE), "{error}");
        fs::remove_dir_all(&root).unwrap();
        let root = sysroot("usertest-no-profile");
        fs::remove_file(root.join(USERTEST_PROFILE_DIR).join(USERTEST_PROFILE)).unwrap();
        let error = format!("{:#}", stage_usertest(&root).unwrap_err());
        assert!(error.contains(USERTEST_PROFILE), "{error}");
        fs::remove_dir_all(&root).unwrap();
        let root = sysroot("usertest-no-grants");
        fs::remove_file(root.join(USERTEST_PROFILE_DIR).join(USERTEST_GRANTS)).unwrap();
        let error = format!("{:#}", stage_usertest(&root).unwrap_err());
        assert!(error.contains(USERTEST_GRANTS), "{error}");
        fs::remove_dir_all(&root).unwrap();
    }

    // Defect caught: a usertest staging over an earlier svctest or ubench
    // staging, which would pack a services-layer image with no usertest.
    #[test]
    fn the_usertest_staging_refuses_an_earlier_services_layer_staging()
    {
        for name in SERVICES_LAYER_HARNESSES
        {
            let root = sysroot("usertest-over-layer");
            fs::write(root.join(SERVICES_DIR).join(name), "an earlier staging").unwrap();
            let refused = format!("{:#}", stage_usertest(&root).unwrap_err());
            assert!(
                refused.contains("plain `cargo xtask mkdisk --usertest`"),
                "{refused}"
            );
            assert!(refused.contains(name), "{refused}");
            fs::remove_dir_all(&root).unwrap();
        }
    }

    // Defect caught: sessiond's usertest recipe drifting from the table of
    // test seeds, or from the places of timed's and devmgr's before them, which
    // sessiond takes by position, so a seed reaches the wrong name.
    #[test]
    fn the_usertest_sessiond_recipe_seeds_the_test_seeds_in_order()
    {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("rootfs")
            .join(TESTS_DIR)
            .join(SESSIOND_USERTEST_RECIPE);
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let value = |key: &str| {
            text.lines()
                .filter(|line| !line.trim_start().starts_with('#'))
                .find_map(|line| {
                    line.split_once('=')
                        .filter(|(k, _)| k.trim() == key)
                        .map(|(_, v)| v.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
                })
                .unwrap_or_else(|| panic!("{} has no {key} line", path.display()))
        };
        // timed's endpoint and devmgr's phase question follow the minters, as in
        // the default recipe (sessiond's `TIMED_SLOT` and `PHASE_SLOT`), and the
        // test seeds follow them.
        let mut want = vec![
            "vfsd.sessions".to_owned(),
            "logd.sessions".to_owned(),
            process_abi::TIMED_NAME.to_owned(),
            "devmgr.phase".to_owned(),
        ];
        want.extend(
            ipc::sessiond_labels::TEST_SEEDS
                .iter()
                .map(|s| (*s).to_owned()),
        );
        assert_eq!(value("seed"), want);
        assert!(
            value("argv")
                .iter()
                .any(|word| word == ipc::sessiond_labels::TEST_SEEDS_ARG)
        );
        // Every other setting is the default recipe's, so the usertest image
        // runs the sessiond the image ships.
        let others = |settings: Vec<String>| -> Vec<String> {
            settings
                .into_iter()
                .filter(|line| !line.starts_with("seed =") && !line.starts_with("argv ="))
                .collect()
        };
        assert_eq!(
            others(settings(TESTS_DIR, SESSIOND_USERTEST_RECIPE)),
            others(settings(SERVICES_DIR, SESSIOND_RECIPE))
        );
    }

    // Defect caught: usertest's plan file naming other apps than the image
    // set's base apps and the programs layer's test set hold, so usertest's
    // /apps and /settings checks fail a view that lists the test profile's
    // sets as composed, or pass one that leaves an app out.
    #[test]
    fn the_usertest_plan_names_the_apps_of_the_image_and_programs_test_sets()
    {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../rootfs/system/tests/usertest.conf");
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let mut named: Vec<&str> = text
            .lines()
            .find_map(|line| {
                line.split_once('=')
                    .filter(|(key, _)| key.trim() == "APPS")
                    .map(|(_, value)| value.trim().split(';').collect())
            })
            .unwrap_or_else(|| panic!("{} has no APPS line", path.display()));
        let mut held: Vec<&str> = crate::apps::base::BASE_APPS
            .iter()
            .map(|app| app.identifier)
            .chain(crate::apps::test_sets::programs_identifiers())
            .collect();
        named.sort_unstable();
        held.sort_unstable();
        assert_eq!(named, held);
    }

    // Defect caught: usertest's plan file reading other files under /apps
    // than the programs layer's test set holds, or with another length or
    // pattern, so its reads fail a view that serves the set's files as
    // sealed, or leave a broken copy unread.
    #[test]
    fn the_usertest_plan_reads_the_files_of_the_programs_test_set()
    {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../rootfs/system/tests/usertest.conf");
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let named: Vec<&str> = text
            .lines()
            .find_map(|line| {
                line.split_once('=')
                    .filter(|(key, _)| key.trim() == "APP_FILES")
                    .map(|(_, value)| value.trim().split(';').collect())
            })
            .unwrap_or_else(|| panic!("{} has no APP_FILES line", path.display()));
        assert_eq!(named, crate::apps::test_sets::app_file_reads());
    }

    // Defect caught: a set whose fixture recipe is renamed or gone staged
    // without it, so the boot runs with the fixture's phase reduced.
    #[test]
    fn a_set_whose_fixture_has_no_recipe_is_refused()
    {
        let root = sysroot("missing");
        fs::remove_file(root.join(TESTS_DIR).join(Fixture::Memhog.recipe())).unwrap();
        let error = format!("{:#}", stage(&root, Set::BurnIn).unwrap_err());
        assert!(error.contains("fixture memhog has no recipe"), "{error}");
        stage(&root, Set::None).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    // Defect caught: a record appended to no line svcmgr passes as the
    // environment, or a second record svctest would read in place of the
    // first.
    #[test]
    fn a_recipe_without_one_env_line_free_of_a_record_is_refused()
    {
        let memhog = [(ENV, "memhog".to_owned())];
        assert_eq!(
            with_env("binary = /x\nenv = A=1  \n", &memhog).unwrap(),
            "binary = /x\nenv = A=1 SVCTEST_FIXTURES=memhog\n"
        );
        assert_eq!(
            with_env(
                "env = A=1",
                &[
                    (ENV, NONE.to_owned()),
                    (PHASES_ENV, "crash_endpoint".to_owned())
                ]
            )
            .unwrap(),
            "env = A=1 SVCTEST_FIXTURES=none SVCTEST_PHASES=crash_endpoint"
        );
        for refused in [
            "binary = /x\n",
            "env = A=1\nenv = B=2\n",
            "env = A=1 SVCTEST_FIXTURES=memhog\n",
        ]
        {
            assert!(with_env(refused, &memhog).is_err(), "{refused:?}");
        }
        with_env("env = SVCTEST_PHASES=x\n", &[(PHASES_ENV, "y".to_owned())]).unwrap_err();
    }

    /// The repository's recipe `dir/name`, its comment and blank lines
    /// dropped and the spacing of each `key = value` line normalised.
    fn settings(dir: &str, name: &str) -> Vec<String>
    {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("rootfs")
            .join(dir)
            .join(name);
        fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                line.split_once('=')
                    .map_or(line.to_owned(), |(key, value)| {
                        let words: Vec<&str> = value.split_whitespace().collect();
                        format!("{} = {}", key.trim(), words.join(" "))
                    })
            })
            .collect()
    }

    // Defect caught: a profile or an image policy the repository ships that
    // sessiond refuses at its start (a byte outside the alphabet in a comment,
    // a key it does not know), so a boot runs without the sessions the file was
    // written for; or one of the services layer's profiles that svctest's
    // sessiond_profiles phase reads sessiond refusing, read otherwise; or a
    // profile whose view service no finite memory_max bounds taken, or
    // memory-unbounded, which the phase reads refused, taken; or image grants
    // beside them that sessiond refuses, but the services layer's two that the
    // phase reads refused (server's, which does not decode, and bound-boot's,
    // of a profile refused), or one of no profile beside it.
    #[test]
    fn the_repository_s_profiles_and_policies_decode_as_sessiond_reads_them()
    {
        let rootfs = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("rootfs");
        let tests = rootfs.join(TEST_SESSIOND_DIR);
        for (dir, policy) in [
            (rootfs.join(PROFILES_DIR), rootfs.join(POLICY)),
            (tests.clone(), tests.join(POLICY_NAME)),
            (rootfs.join(USERTEST_PROFILE_DIR), rootfs.join(POLICY)),
        ]
        {
            let bytes = fs::read(&policy).unwrap();
            let policy = sessiond_config::policy::decode(&bytes)
                .unwrap_or_else(|e| panic!("{}: {e:?}", policy.display()));
            let mut read = 0;
            for entry in fs::read_dir(&dir).unwrap()
            {
                let path = entry.unwrap().path();
                let Some(name) = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.strip_suffix(PROFILE_SUFFIX))
                else
                {
                    continue;
                };
                read += 1;
                let bytes = fs::read(&path).unwrap();
                let decoded = sessiond_config::profile::decode(name.as_bytes(), &bytes);
                if name == "restart-unbounded"
                {
                    assert!(decoded.is_err(), "{} decodes", path.display());
                    continue;
                }
                let profile = decoded.unwrap_or_else(|e| panic!("{}: {e:?}", path.display()));
                assert_eq!(
                    sessiond_config::launch::bounds_view(
                        profile.memory_max,
                        profile.services_share
                    ),
                    name != "memory-unbounded",
                    "{}: its view service's bound",
                    path.display()
                );
                let checked = sessiond_config::policy::check_profile(&profile, &policy);
                assert_eq!(
                    checked.is_err(),
                    name == "bound-boot",
                    "{}: {checked:?}",
                    path.display()
                );
            }
            assert!(read > 0, "{} holds no profile", dir.display());
            for entry in fs::read_dir(&dir).unwrap()
            {
                let path = entry.unwrap().path();
                let Some(name) = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.strip_suffix(GRANTS_SUFFIX))
                else
                {
                    continue;
                };
                assert!(
                    dir.join(format!("{name}{PROFILE_SUFFIX}")).is_file(),
                    "{}: no profile {name} beside it",
                    path.display()
                );
                let bytes = fs::read(&path).unwrap();
                let decoded = sessiond_config::grants::decode(name.as_bytes(), &bytes);
                assert_eq!(
                    decoded.is_err(),
                    name == "server",
                    "{}: {decoded:?}",
                    path.display()
                );
            }
        }
        assert!(
            rootfs
                .join(USERTEST_PROFILE_DIR)
                .join(USERTEST_GRANTS)
                .is_file()
        );
    }

    // Defect caught: a set naming a fixture whose recipe the repository does
    // not ship, or svctest's repository recipe carrying a record of its own,
    // which every staging would refuse.
    #[test]
    fn the_repository_ships_each_sets_recipes()
    {
        let tests = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("rootfs")
            .join(TESTS_DIR);
        for set in Set::ALL
        {
            for fixture in set.fixtures()
            {
                assert!(
                    tests.join(fixture.recipe()).is_file(),
                    "{}: no {}",
                    set.name(),
                    fixture.recipe()
                );
            }
        }
        let recipe = fs::read_to_string(tests.join(SVCTEST_RECIPE)).unwrap();
        with_env(
            &recipe,
            &[(ENV, NONE.to_owned()), (PHASES_ENV, "x".to_owned())],
        )
        .unwrap();
        assert!(tests.join(UBENCH_RECIPE).is_file());
    }

    // Defect caught: a test recipe drifted from the default it stands in for,
    // so the services layer tests another service than the image ships. Each
    // differs in the lines that make it the test's: crashd's names crashme for
    // core dumps, keeps a smaller core directory and holds a fault for a
    // shorter stall, oomd's acts after a shorter cooldown, sessiond's holds the
    // registrations svctest names, logdisk's keeps smaller files, crashd's,
    // sessiond's, pwrmgr's and acpid's publish their no-right twins, and
    // pwrmgr's, acpid's and timed's the `GRANT` ones.
    #[test]
    fn each_test_recipe_is_its_default_but_for_its_own_lines()
    {
        for (name, swaps) in [
            (
                CRASHD_RECIPE,
                &[
                    (
                        "env = CORE_DUMP=no CRASHD_OOM_STALL_MS=10000",
                        "env = CORE_DUMP=crashme CORE_DIR_BYTES=4194304 CRASHD_OOM_STALL_MS=5000",
                    ),
                    (
                        "provides = crashd.core:client+live-core:grant",
                        "provides = crashd.core:client+live-core:grant crashd.deny:client",
                    ),
                ][..],
            ),
            (
                OOMD_RECIPE,
                &[(
                    "env = OOMD_GRACE_MS=2000 OOMD_COOLDOWN_MS=5000 OOMD_STOP=yes",
                    "env = OOMD_GRACE_MS=2000 OOMD_COOLDOWN_MS=1000 OOMD_STOP=yes",
                )],
            ),
            (
                SESSIOND_RECIPE,
                &[
                    ("argv = sessiond", "argv = sessiond hold"),
                    (
                        "provides = sessiond.operator:client+operator+remote:grant \
                         sessiond.console:client+operator+console:grant \
                         sessiond.shutdown:client+shutdown",
                        "provides = sessiond.operator:client+operator+remote:grant \
                         sessiond.console:client+operator+console:grant \
                         sessiond.shutdown:client+shutdown sessiond.deny:client",
                    ),
                ],
            ),
            (
                LOGDISK_RECIPE,
                &[(
                    "env = LOGDISK_FILES=4 LOGDISK_FILE_BYTES=1048576",
                    "env = LOGDISK_FILES=64 LOGDISK_FILE_BYTES=32768",
                )],
            ),
            (
                PWRMGR_RECIPE,
                &[(
                    "provides = pwrmgr.shutdown:client+shutdown pwrmgr.suspend:client+suspend",
                    "provides = pwrmgr.shutdown:client+shutdown pwrmgr.suspend:client+suspend \
                     pwrmgr.deny:client pwrmgr.shutdown.test:client+shutdown:grant",
                )],
            ),
            (
                ACPID_RECIPE,
                &[(
                    "provides = acpid.power:client+power",
                    "provides = acpid.power:client+power acpid.deny:client \
                     acpid.power.test:client+power:grant",
                )],
            ),
            (
                TIMED_RECIPE,
                &[(
                    "provides = timed",
                    "provides = timed timed.test:client:grant",
                )],
            ),
        ]
        {
            let default = settings(SERVICES_DIR, name);
            let test = settings(TESTS_DIR, name);
            for (default_line, _) in swaps
            {
                assert!(
                    default.iter().any(|l| l == default_line),
                    "{name}: {default:?}"
                );
            }
            let swapped: Vec<String> = default
                .iter()
                .map(|l| {
                    swaps
                        .iter()
                        .find(|(default_line, _)| l == default_line)
                        .map_or_else(|| l.clone(), |(_, test_line)| (*test_line).to_owned())
                })
                .collect();
            assert_eq!(test, swapped, "{name}");
        }
    }

    // Defect caught: spaces files that no longer define the spaces the
    // machine_config phase looks for, or an image spaces file the pack writes
    // where sessiond does not read it.
    #[test]
    fn the_test_spaces_files_define_the_spaces_machine_config_expects()
    {
        use svctest_fixtures::statements as fixture;

        assert_eq!(format!("/{SPACES}"), sessiond_config::SPACES_PATH);
        assert_eq!(fixture::SPACES_NAME, sessiond_config::STATEMENT_SPACES_NAME);
        let image = sessiond_config::spaces::decode(fixture::IMAGE_SPACES.as_bytes()).unwrap();
        let image: Vec<_> = image.spaces().map(|space| space.name).collect();
        assert_eq!(image, [fixture::IMAGE_SPACE]);
        let statement =
            sessiond_config::spaces::decode(fixture::STATEMENT_SPACES.as_bytes()).unwrap();
        let held: Vec<_> = statement
            .granted(fixture::OWNED_PROFILE)
            .map(|(space, grant)| (space.name, grant.read_only))
            .collect();
        assert_eq!(
            held,
            [(fixture::SPACE, false), (fixture::IMAGE_SPACE, false)]
        );
        let unheld: Vec<_> = statement
            .granted(fixture::DAMAGED_PROFILE)
            .map(|(space, _)| space.name)
            .collect();
        assert_eq!(unheld, [fixture::UNHELD_SPACE]);
    }

    // Defect caught: the svctest image's policy not admitting the root that signs the test
    // statement, so no session's tree is given the machine root; an admit line left in a
    // sysroot whose pack writes no statement, or written into the policy of an image that
    // stages no svctest; or a line the policy decoder refuses; or a grants ceiling left beside a
    // policy that admits no statement, or one that does not bound the test statement's machine
    // grants as the machine_config phase expects.
    #[test]
    fn the_svctest_policy_admits_the_test_statement_when_the_pack_writes_it()
    {
        use sessiond_config::grants::{Scope, decode, decode_ceiling};
        use svctest_fixtures::statements as fixture;

        use crate::apps::test_sets::{LEADER_SOURCE, PROGRAM_SOURCE};

        let root = scratch("machine-admit");
        let signer =
            crate::signing::testing::signer(&root.join("keys"), crate::arch::Arch::Riscv64);
        let sysroot = root.join("sysroot");
        let policy = sysroot.join(POLICY);
        fs::create_dir_all(policy.parent().unwrap()).unwrap();
        let read = || fs::read_to_string(&policy).unwrap();
        let base = "interface.remote = operator\n";
        fs::write(&policy, base).unwrap();
        write_machine_admit(&sysroot, &signer).unwrap();
        assert_eq!(read(), base, "a policy of an image that stages no svctest");
        let recipe = sysroot.join(ImageHarness::Svctest.staged().unwrap());
        fs::create_dir_all(recipe.parent().unwrap()).unwrap();
        fs::write(&recipe, "").unwrap();
        fs::write(&policy, format!("{base}machine-config = admit 00\n")).unwrap();
        let ceiling = sysroot.join(CEILING);
        fs::write(&ceiling, "stale").unwrap();
        let spaces = sysroot.join(SPACES);
        fs::write(&spaces, "stale").unwrap();
        write_machine_admit(&sysroot, &signer).unwrap();
        assert_eq!(read(), base, "a sysroot whose pack writes no statement");
        assert!(
            !ceiling.exists(),
            "a ceiling beside a policy that admits no statement"
        );
        assert!(
            !spaces.exists(),
            "a spaces file beside a policy that admits no statement"
        );
        for source in [PROGRAM_SOURCE, LEADER_SOURCE]
        {
            let path = sysroot.join(source);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"program").unwrap();
        }
        write_machine_admit(&sysroot, &signer).unwrap();
        let pin = crate::signing::store::hex(&signer.root_pin().unwrap());
        let admitted = format!(
            "{base}machine-config = admit local {pin}\nmachine-config.trust = {MACHINE_TRUST}\n{MACHINE_LINES}"
        );
        assert_eq!(read(), admitted);
        let text = read();
        let decoded = sessiond_config::policy::decode(text.as_bytes()).unwrap();
        let machine = decoded.machine.expect("the policy admits a statement");
        assert_eq!(machine.trust, MACHINE_TRUST);
        for field in svctest_fixtures::statements::PROFILE_FIELDS.split(' ')
        {
            assert!(machine.admits_profile_field(field), "{field}");
        }
        let (pins, count) = machine.pins();
        assert_eq!(count, 1);
        assert_eq!(pins[0], signer.root_pin().unwrap());
        assert!(machine.local(), "the policy admits the machine local root");
        for section in sessiond_config::policy::SECTIONS
        {
            assert!(machine.admits_section(section), "{section}");
        }
        assert_eq!(fs::read_to_string(&spaces).unwrap(), fixture::IMAGE_SPACES);
        // The ceiling bounds the leader fixture's app in the system scope and
        // the machine app's hidden entry in the machine scope; of the test
        // statement's machine grants it bounds the first line and not the
        // second.
        assert_eq!(
            fs::read_to_string(&ceiling).unwrap(),
            fixture::GRANTS_CEILING
        );
        let bound = decode_ceiling(fixture::GRANTS_CEILING.as_bytes()).unwrap();
        assert!(
            bound
                .bound(Scope::System, "test.seraph.leader", "leader")
                .is_some()
        );
        assert!(
            bound
                .bound(
                    Scope::Machine,
                    fixture::MACHINE_APP,
                    fixture::MACHINE_LEADER_ENTRY
                )
                .is_some()
        );
        assert_eq!(fixture::GRANTS_DIR, sessiond_config::STATEMENT_GRANTS_DIR);
        let owned = decode(
            fixture::OWNED_PROFILE.as_bytes(),
            fixture::OWNED_GRANTS.as_bytes(),
        )
        .unwrap();
        let unbounded: Vec<String> = owned
            .lines()
            .filter(|line| {
                [Scope::System, Scope::Machine]
                    .iter()
                    .all(|&scope| bound.bound(scope, line.identifier, line.entry).is_none())
            })
            .map(|line| format!("{} {}", line.identifier, line.entry))
            .collect();
        assert_eq!(unbounded, [fixture::UNBOUNDED_GRANT]);
        write_machine_admit(&sysroot, &signer).unwrap();
        assert_eq!(read(), admitted, "a second sign");
        let _ = fs::remove_dir_all(&root);
    }

    // Defect caught: svctest's trust request left staged for an image that
    // stages no svctest, so the default or usertest image enrols the machine
    // local test root; a developer's staged request cleared by a pack, or
    // replaced by svctest's staging, so the image silently drops it; or
    // svctest staged without the request, so `admit local` matches nothing.
    #[test]
    fn svctest_s_trust_request_is_staged_for_svctest_alone()
    {
        use crate::signing::request;

        let root = scratch("machine-local-request");
        let signer = crate::signing::testing::signer(&root.join("keys"), crate::arch::Arch::X86_64);
        let ctx = crate::context::Context {
            root: root.clone(),
            sysroot: root.join("sysroot"),
            target_dir: root.join("target"),
        };
        let staged = || fs::read(request::staged_path(&ctx)).ok();
        stage_request_of(&ctx, &signer).unwrap();
        let svctest = staged().expect("svctest's request staged");
        assert!(request::is_machine_local_test(&svctest));
        assert_eq!(
            Some(svctest.clone()),
            request::machine_local_test(&signer).unwrap()
        );
        // Staged again, it is left as it is.
        stage_request_of(&ctx, &signer).unwrap();
        assert_eq!(staged(), Some(svctest.clone()));

        // A pack of a sysroot that stages svctest keeps it; one that stages
        // none clears it.
        let recipe = ctx.sysroot.join(ImageHarness::Svctest.staged().unwrap());
        fs::create_dir_all(recipe.parent().unwrap()).unwrap();
        fs::write(&recipe, "").unwrap();
        clear_machine_local_request(&ctx).unwrap();
        assert_eq!(staged(), Some(svctest));
        fs::remove_file(&recipe).unwrap();
        clear_machine_local_request(&ctx).unwrap();
        assert_eq!(staged(), None);

        // Another request is kept by every pack and refused by svctest's
        // staging, which leaves it staged.
        let other = request::build(
            &request::Contents {
                add: vec![signer.store().to_vec()],
                ..request::Contents::default()
            },
            None,
        )
        .unwrap();
        request::stage(&ctx, &other).unwrap();
        clear_machine_local_request(&ctx).unwrap();
        assert_eq!(staged(), Some(other.clone()));
        let error = format!("{:#}", stage_request_of(&ctx, &signer).unwrap_err());
        assert!(error.contains("trust-request --clear"), "{error}");
        assert_eq!(staged(), Some(other));
        let _ = fs::remove_dir_all(&root);
    }

    // Defect caught: a profile of the services layer led by another app than
    // the test apps that run svctest (the fixtures set's leader app, the test
    // statement's machine app, the hidden app's hidden entry, which leads the job-leader
    // session, and the server app's entry, which leads app-server, and its
    // missing entry, which other-hidden names); a services layer with no image policy of its own; or
    // either sessiond recipe naming a leader in its argv again, so the two
    // would lead sessions differently.
    #[test]
    fn the_services_layer_s_profiles_are_led_by_the_leader_fixture()
    {
        let tests = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("rootfs")
            .join(TEST_SESSIOND_DIR);
        assert!(tests.join(POLICY_NAME).is_file());
        let mut profiles = 0usize;
        for entry in fs::read_dir(&tests).unwrap()
        {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "profile")
            {
                continue;
            }
            let leaders: Vec<String> = fs::read_to_string(&path)
                .unwrap()
                .lines()
                .filter(|line| !line.trim_start().starts_with('#'))
                .filter_map(|line| line.split_once('='))
                .filter(|(key, _)| key.trim() == "leader")
                .map(|(_, value)| value.split_whitespace().collect::<Vec<_>>().join(" "))
                .collect();
            let app = format!(
                "app {} {}",
                svctest_fixtures::apps::LEADER_APP,
                svctest_fixtures::apps::LEADER_ENTRY
            );
            let machine = format!(
                "app {} {}",
                svctest_fixtures::statements::MACHINE_APP,
                svctest_fixtures::statements::MACHINE_LEADER_ENTRY
            );
            let job_leader = format!(
                "app {} {}",
                svctest_fixtures::apps::HIDDEN_APP,
                svctest_fixtures::apps::HIDDEN_ENTRY
            );
            let server = format!(
                "app {} {}",
                svctest_fixtures::apps::SERVER_APP,
                svctest_fixtures::apps::SERVER_ENTRY
            );
            let other_hidden = format!(
                "app {} {}",
                svctest_fixtures::apps::SERVER_APP,
                svctest_fixtures::apps::LEADER_ENTRY
            );
            assert!(
                leaders == [app]
                    || leaders == [machine]
                    || leaders == [job_leader]
                    || leaders == [server]
                    || leaders == [other_hidden],
                "{}: {leaders:?}",
                path.display()
            );
            profiles = profiles.saturating_add(1);
        }
        assert_ne!(profiles, 0);
        for dir in [SERVICES_DIR, TESTS_DIR]
        {
            for line in settings(dir, SESSIOND_RECIPE)
            {
                if let Some(argv) = line.strip_prefix("argv = ")
                {
                    assert_eq!(
                        crate::layers::named_paths(argv),
                        Vec::<&str>::new(),
                        "{dir}: {argv}"
                    );
                }
            }
        }
    }

    /// The milliseconds the `env` line of the repository's recipe `dir/name`
    /// gives `key`.
    fn env_ms(dir: &str, name: &str, key: &str) -> u64
    {
        let prefix = format!("{key}=");
        settings(dir, name)
            .iter()
            .filter_map(|line| line.strip_prefix("env = "))
            .flat_map(str::split_whitespace)
            .find_map(|pair| pair.strip_prefix(prefix.as_str()))
            .and_then(|ms| ms.parse().ok())
            .unwrap_or_else(|| panic!("{dir}/{name}: no {key} in its env line"))
    }

    // Defect caught: crashd's stall, the default's or svctest's, no longer
    // longer than oomd's grace and cooldown together in the same image, so a
    // fault held from the level's rise times out before oomd's second stop
    // can free memory, and svctest's oom phases see the held write die.
    #[test]
    fn crashds_stall_outlasts_oomds_grace_and_cooldown()
    {
        for dir in [SERVICES_DIR, TESTS_DIR]
        {
            let stall = env_ms(dir, CRASHD_RECIPE, "CRASHD_OOM_STALL_MS");
            let grace = env_ms(dir, OOMD_RECIPE, "OOMD_GRACE_MS");
            let cooldown = env_ms(dir, OOMD_RECIPE, "OOMD_COOLDOWN_MS");
            assert!(
                stall > grace.saturating_add(cooldown),
                "{dir}: a {stall} ms stall against a {grace} ms grace and a {cooldown} ms cooldown"
            );
        }
    }
}
