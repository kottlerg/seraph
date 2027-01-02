// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/fixtures/src/lib.rs

//! The fixtures the svctest boot co-stages, the named sets of them a staging
//! picks, and the record of the staged set that svctest checks the image
//! against (docs/testing.md § Gating).
//!
//! A fixture is a test recipe under `/system/config/svcmgr/tests/` that one or more
//! svctest phases drive when it is staged into `/system/config/svcmgr/services/`.
//! `cargo xtask mkdisk --svctest <set>` stages svctest's recipe with the
//! fixtures of one [`Set`] and writes the set into the staged recipe's `env`
//! line as [`ENV`]`=<fixture>,...`, or [`ENV`]`=`[`NONE`] for the empty set.
//! svctest parses that record ([`Declared::parse`]) and refuses a run whose
//! image disagrees with it ([`Declared::mismatches`]): a declared fixture with no staged
//! recipe, or a staged fixture recipe the record does not declare. A phase
//! whose fixture is not declared skips, and logs that it did.
//!
//! Every set that selects no phases also stages crashd's svctest recipe
//! ([`CRASHD_RECIPE`]) over the default one, so svctest's crashd phases find
//! a core of each faulting mode of the `crashme` fixture in `/data/machine/crash`. The
//! `crash-endpoint` set stages no crashd, which leaves procmgr's crash
//! endpoint free for svctest to register as the crash service, and selects
//! the one phase that does: its staging writes [`PHASES_ENV`]`=crash_endpoint`
//! into the recipe, and svctest then runs its startup and fixture-check
//! phases and the phases that record names ([`Set::phases`],
//! [`selects`]). The `fs-persist` set stages no crashd either, nor
//! logdisk, nor a profile that starts a session at boot
//! ([`Set::stages_disk_writers`]), and selects the two phases of
//! `cargo xtask test fs-persist`, which alone stages it ([`persist`]). Whether crashd is staged follows from that record
//! ([`crashd_staged`]), which svctest checks the image against too.
//!
//! The crate performs no IPC and issues no syscalls, so it stays host-testable
//! ([coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants)).

#![cfg_attr(not(test), no_std)]

pub mod apps;
pub mod persist;
pub mod statements;

use core::fmt;

/// The `env` key of the staged set's record in svctest's staged recipe.
pub const ENV: &str = "SVCTEST_FIXTURES";

/// The record of the empty set.
pub const NONE: &str = "none";

/// The `env` key of the phase selection in svctest's staged recipe, which
/// a set that runs only some phases writes ([`Set::phases`]).
pub const PHASES_ENV: &str = "SVCTEST_PHASES";

/// The file name of crashd's svctest recipe under `/system/config/svcmgr/tests/`,
/// staged over crashd's default recipe of the same name.
pub const CRASHD_RECIPE: &str = "crashd.svc";

/// The path svcmgr reads crashd's staged recipe from.
pub const CRASHD_STAGED_PATH: &str = "/system/config/svcmgr/services/crashd.svc";

/// The directory of the cold-name files, which the build installs on the
/// root volume of every image that holds the test features: empty files
/// that nothing walks before the `logd_reserve` phase looks each up once
/// while memory is critical (services/svctest/README.md § `logd_reserve`).
pub const COLD_NAMES_DIR: &str = "system/tests/fixtures/cold-names";

/// The binary the release fixtures are copies of, installed at
/// `/system/tests/fixtures/programs/spawn-target`.
pub const RELEASE_FIXTURE_SOURCE: &str = "spawn-target";

/// The directory the release fixtures install in, beside
/// [`RELEASE_FIXTURE_SOURCE`].
pub const RELEASE_FIXTURES_DIR: &str = "/system/tests/fixtures/programs";

/// How a release fixture's release note is broken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReleaseDefect
{
    /// No record of the release note's type: every record is retyped.
    Absent,
    /// The first record's descriptor is shorter than a release.
    Malformed,
    /// The note declares the release after the image's, by one patch.
    Newer,
    /// The note declares a release before the oldest the image serves.
    Older,
}

/// A release fixture: a copy of [`RELEASE_FIXTURE_SOURCE`] whose release
/// note the build breaks as `defect` says, and nothing else, before the pack
/// signs it. procmgr refuses each at create
/// (`procmgr_errors::RELEASE_NOT_SERVED`), which svctest's
/// `procmgr_release_refusals` phase checks; the image check requires each to
/// be refused as `defect` says and every other binary to declare the image's
/// release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseFixture
{
    /// The install path, under [`RELEASE_FIXTURES_DIR`].
    pub path: &'static str,
    /// How its note is broken.
    pub defect: ReleaseDefect,
}

/// The release fixtures, one of each defect.
pub const RELEASE_FIXTURES: [ReleaseFixture; 4] = [
    ReleaseFixture {
        path: "/system/tests/fixtures/programs/release-absent",
        defect: ReleaseDefect::Absent,
    },
    ReleaseFixture {
        path: "/system/tests/fixtures/programs/release-malformed",
        defect: ReleaseDefect::Malformed,
    },
    ReleaseFixture {
        path: "/system/tests/fixtures/programs/release-newer",
        defect: ReleaseDefect::Newer,
    },
    ReleaseFixture {
        path: "/system/tests/fixtures/programs/release-older",
        defect: ReleaseDefect::Older,
    },
];

/// The release fixture installed at `install`, a path from the root of the
/// root filesystem with or without its leading `/`, if any.
#[must_use]
pub fn release_fixture(install: &str) -> Option<ReleaseFixture>
{
    let install = install.trim_start_matches('/');
    RELEASE_FIXTURES
        .into_iter()
        .find(|fixture| fixture.path.trim_start_matches('/') == install)
}

/// The number of cold-name files, more than the nodes one page of the root
/// filesystem driver's node table holds (127: `fs_session::paged::USE_WORDS`
/// words of four per node), so their first walks need at least one new page
/// of it.
pub const COLD_NAMES: usize = 192;

/// The file name of cold-name file `index`: `c` and the index in three
/// decimal digits, a short name the FAT volume stores as it is. `index`
/// is below [`COLD_NAMES`]; a larger one keeps its last three digits.
#[must_use]
pub const fn cold_name(index: usize) -> [u8; 4]
{
    [
        b'c',
        decimal_digit(index, 100),
        decimal_digit(index, 10),
        decimal_digit(index, 1),
    ]
}

/// The ASCII decimal digit of `value` at `place` (1, 10, 100, ...; never
/// zero).
const fn decimal_digit(value: usize, place: usize) -> u8
{
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a value modulo 10 fits a u8"
    )]
    let digit = match value.checked_div(place)
    {
        Some(quotient) => quotient.wrapping_rem(10) as u8,
        None => 0,
    };
    b'0'.wrapping_add(digit)
}

/// Whether a run whose recipe carries the phase selection `phases` (the
/// value of [`PHASES_ENV`], `None` when the recipe sets none) has crashd
/// staged: a run of every phase does, the run of a selection does not.
#[must_use]
pub const fn crashd_staged(phases: Option<&str>) -> bool
{
    phases.is_none()
}

/// Whether the phase selection `phases` (a [`PHASES_ENV`] value: phase
/// names separated by commas) names `phase`.
#[must_use]
pub fn selects(phases: &str, phase: &str) -> bool
{
    phases.split(',').any(|name| name == phase)
}

/// A fixture the svctest boot may co-stage. Its recipe is
/// `/system/config/svcmgr/tests/<name>.svc`, staged as
/// `/system/config/svcmgr/services/<name>.svc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fixture
{
    /// `crasher` (`restart = always`), which faults on every spawn and so
    /// drives svcmgr's restart path for the whole run.
    Crasher,
    /// `crasher-worker`, the crasher's worker-fault role, which the
    /// `svcmgr_worker_fault_restart`, `svcmgr_stop_service` and
    /// `critical_creates` phases drive.
    CrasherWorker,
    /// `crasher-boot`, the crasher's boot-fault role, which the
    /// `svcmgr_boot_death` phase drives.
    CrasherBoot,
    /// `crasher-once`, the crasher's worker-fault role under
    /// `restart = never`, which the `svcmgr_one_shot_death` phase drives.
    CrasherOnce,
    /// `initflood`, which floods init-logd while logd takes the log service
    /// over, and whose outcome the `logd_handover` phase reads.
    InitFlood,
    /// `memhog`, which the `svcmgr_stop_service`, `oom_policy`,
    /// `rtc_create_retry` and `logd_reserve` phases fill memory with.
    Memhog,
    /// `reserve-creator`, which the `logd_reserve` phase has create from
    /// the reserve while memory is critical.
    ReserveCreator,
    /// `stopsrc`, the stop source of the program class the
    /// `svcmgr_stop_service` and `oom_policy` phases read and stop, and
    /// whose gate the `oom_policy` and `rtc_create_retry` phases hold oomd
    /// off memhog with.
    Stopsrc,
}

impl Fixture
{
    /// Every fixture, in the order a record lists them.
    pub const ALL: [Fixture; 8] = [
        Fixture::Crasher,
        Fixture::CrasherWorker,
        Fixture::CrasherBoot,
        Fixture::CrasherOnce,
        Fixture::InitFlood,
        Fixture::Memhog,
        Fixture::ReserveCreator,
        Fixture::Stopsrc,
    ];

    /// The fixture's name: its recipe's file name less `.svc`, and its name
    /// in a record.
    #[must_use]
    pub const fn name(self) -> &'static str
    {
        match self
        {
            Fixture::Crasher => "crasher",
            Fixture::CrasherWorker => "crasher-worker",
            Fixture::CrasherBoot => "crasher-boot",
            Fixture::CrasherOnce => "crasher-once",
            Fixture::InitFlood => "initflood",
            Fixture::Memhog => "memhog",
            Fixture::ReserveCreator => "reserve-creator",
            Fixture::Stopsrc => "stopsrc",
        }
    }

    /// The fixture's recipe's file name.
    #[must_use]
    pub const fn recipe(self) -> &'static str
    {
        match self
        {
            Fixture::Crasher => "crasher.svc",
            Fixture::CrasherWorker => "crasher-worker.svc",
            Fixture::CrasherBoot => "crasher-boot.svc",
            Fixture::CrasherOnce => "crasher-once.svc",
            Fixture::InitFlood => "initflood.svc",
            Fixture::Memhog => "memhog.svc",
            Fixture::ReserveCreator => "reserve-creator.svc",
            Fixture::Stopsrc => "stopsrc.svc",
        }
    }

    /// The path svcmgr reads the staged recipe from.
    #[must_use]
    pub const fn staged_path(self) -> &'static str
    {
        match self
        {
            Fixture::Crasher => "/system/config/svcmgr/services/crasher.svc",
            Fixture::CrasherWorker => "/system/config/svcmgr/services/crasher-worker.svc",
            Fixture::CrasherBoot => "/system/config/svcmgr/services/crasher-boot.svc",
            Fixture::CrasherOnce => "/system/config/svcmgr/services/crasher-once.svc",
            Fixture::InitFlood => "/system/config/svcmgr/services/initflood.svc",
            Fixture::Memhog => "/system/config/svcmgr/services/memhog.svc",
            Fixture::ReserveCreator => "/system/config/svcmgr/services/reserve-creator.svc",
            Fixture::Stopsrc => "/system/config/svcmgr/services/stopsrc.svc",
        }
    }

    /// The fixture named `name` in a record.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Fixture>
    {
        Fixture::ALL.into_iter().find(|f| f.name() == name)
    }

    /// The fixture's bit in a [`Declared`].
    const fn bit(self) -> u8
    {
        1 << (self as u8)
    }
}

/// A named fixture set: what a staging of the svctest boot co-stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Set
{
    /// The canonical svctest cells (`build-test.yml`) and the local host
    /// runs that stage svctest as they do: every fixture.
    Ci,
    /// The burn-in svctest cell (`burnin.yml`): no crasher role, so the
    /// repeated boots run no fault fixture, and no `initflood`; `memhog`,
    /// `reserve-creator` and `stopsrc`.
    BurnIn,
    /// No fixture: every fixture phase skips.
    None,
    /// No fixture and no crashd: the run of procmgr's crash endpoint with
    /// svctest as the crash service, which only a boot without crashd
    /// drives. Its staging selects the `crash_endpoint` phase.
    CrashEndpoint,
    /// No fixture, no crashd, no logdisk and no session started at boot: the two
    /// boots of `cargo xtask test fs-persist`, which alone stages it. It selects the `fs_persist_verify`
    /// and `fs_persist_write` phases ([`persist`]).
    FsPersist,
}

impl Set
{
    /// Every set.
    pub const ALL: [Set; 5] = [
        Set::Ci,
        Set::BurnIn,
        Set::None,
        Set::CrashEndpoint,
        Set::FsPersist,
    ];

    /// The set's name, as `mkdisk --svctest` takes it, apart from
    /// [`Set::FsPersist`], which only its case stages.
    #[must_use]
    pub const fn name(self) -> &'static str
    {
        match self
        {
            Set::Ci => "ci",
            Set::BurnIn => "burn-in",
            Set::None => "none",
            Set::CrashEndpoint => "crash-endpoint",
            Set::FsPersist => "fs-persist",
        }
    }

    /// The set's fixtures, in the order a record lists them.
    #[must_use]
    pub const fn fixtures(self) -> &'static [Fixture]
    {
        match self
        {
            Set::Ci => &Fixture::ALL,
            Set::BurnIn => &[Fixture::Memhog, Fixture::ReserveCreator, Fixture::Stopsrc],
            Set::None | Set::CrashEndpoint | Set::FsPersist => &[],
        }
    }

    /// The phases a run of the set selects, beyond the startup and
    /// fixture-check phases every run makes, as its [`PHASES_ENV`] record
    /// lists them; `None` for a run of every phase.
    #[must_use]
    pub const fn phases(self) -> Option<&'static str>
    {
        match self
        {
            Set::CrashEndpoint => Some("crash_endpoint"),
            Set::FsPersist => Some("fs_persist_verify,fs_persist_write"),
            Set::Ci | Set::BurnIn | Set::None => None,
        }
    }

    /// Whether a staging of the set keeps what writes to the disk beside
    /// svctest: logdisk, which appends log lines to the root partition, and the
    /// image profiles that start a session at boot, for whose owners vfsd makes
    /// directories on the data partition. A power-off waits for no write of
    /// theirs, and the host checks both volumes after the first boot of
    /// `fs-persist`.
    #[must_use]
    pub const fn stages_disk_writers(self) -> bool
    {
        !matches!(self, Set::FsPersist)
    }

    /// Whether a staging of the set stages crashd's svctest recipe.
    #[must_use]
    pub const fn stages_crashd(self) -> bool
    {
        crashd_staged(self.phases())
    }
}

/// The fixtures a record declares staged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Declared(u8);

impl Declared
{
    /// The declaration of exactly `fixtures`.
    #[must_use]
    pub fn of(fixtures: &[Fixture]) -> Declared
    {
        Declared(fixtures.iter().fold(0, |bits, f| bits | f.bit()))
    }

    /// Whether `fixture` is declared staged.
    #[must_use]
    pub const fn contains(self, fixture: Fixture) -> bool
    {
        self.0 & fixture.bit() != 0
    }

    /// The declaration a record states: [`NONE`], or fixture names separated
    /// by commas.
    ///
    /// # Errors
    ///
    /// When the record is empty, names a fixture this crate does not know,
    /// names one twice, or names [`NONE`] beside a fixture.
    pub fn parse(record: &str) -> Result<Declared, ParseError<'_>>
    {
        if record == NONE
        {
            return Ok(Declared(0));
        }
        if record.is_empty()
        {
            return Err(ParseError::Empty);
        }
        let mut declared = Declared(0);
        for name in record.split(',')
        {
            if name == NONE
            {
                return Err(ParseError::NoneBesideFixture);
            }
            let fixture = Fixture::from_name(name).ok_or(ParseError::Unknown(name))?;
            if declared.contains(fixture)
            {
                return Err(ParseError::Repeated(fixture));
            }
            declared.0 |= fixture.bit();
        }
        Ok(declared)
    }
}

/// Why [`Declared::parse`] refused a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError<'a>
{
    /// The record is empty.
    Empty,
    /// The record names no known fixture here.
    Unknown(&'a str),
    /// The record names this fixture twice.
    Repeated(Fixture),
    /// The record names [`NONE`] beside a fixture.
    NoneBesideFixture,
}

impl fmt::Display for ParseError<'_>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self
        {
            ParseError::Empty => write!(f, "the record is empty"),
            ParseError::Unknown(name) => write!(f, "{name:?} is no svctest fixture"),
            ParseError::Repeated(fixture) => write!(f, "{} is named twice", fixture.name()),
            ParseError::NoneBesideFixture => write!(f, "{NONE:?} is named beside a fixture"),
        }
    }
}

/// How the image disagrees with the record about one fixture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mismatch
{
    /// Declared, and its recipe is not staged.
    Missing(Fixture),
    /// Its recipe is staged, and the record does not declare it.
    Undeclared(Fixture),
}

impl fmt::Display for Mismatch
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self
        {
            Mismatch::Missing(fixture) => write!(
                f,
                "fixture {} is in the staged set, and {} is not staged",
                fixture.name(),
                fixture.staged_path()
            ),
            Mismatch::Undeclared(fixture) => write!(
                f,
                "{} is staged, and fixture {} is not in the staged set",
                fixture.staged_path(),
                fixture.name()
            ),
        }
    }
}

impl Declared
{
    /// How the image disagrees with the declaration, fixture by fixture in
    /// [`Fixture::ALL`]'s order, `staged` telling whether a fixture's
    /// recipe is staged; empty when it agrees.
    pub fn mismatches(
        self,
        mut staged: impl FnMut(Fixture) -> bool,
    ) -> impl Iterator<Item = Mismatch>
    {
        Fixture::ALL.into_iter().filter_map(move |fixture| {
            match (self.contains(fixture), staged(fixture))
            {
                (true, false) => Some(Mismatch::Missing(fixture)),
                (false, true) => Some(Mismatch::Undeclared(fixture)),
                _ => None,
            }
        })
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a release fixture installed outside the source's
    // directory, under a name another fixture has, or not found by its own
    // install path, so the image check holds it, or another binary, to the
    // wrong rule.
    #[test]
    fn release_fixtures_are_distinct_files_beside_their_source()
    {
        let defects: std::collections::HashSet<_> =
            RELEASE_FIXTURES.iter().map(|f| f.defect).collect();
        assert_eq!(defects.len(), RELEASE_FIXTURES.len());
        for fixture in RELEASE_FIXTURES
        {
            let name = fixture
                .path
                .strip_prefix(RELEASE_FIXTURES_DIR)
                .and_then(|rest| rest.strip_prefix('/'))
                .unwrap_or_else(|| panic!("{} is not in {RELEASE_FIXTURES_DIR}", fixture.path));
            assert!(
                !name.contains('/') && name != RELEASE_FIXTURE_SOURCE,
                "{name}"
            );
            assert_eq!(release_fixture(fixture.path), Some(fixture));
            assert_eq!(release_fixture(&fixture.path[1..]), Some(fixture));
        }
        let source = format!("{RELEASE_FIXTURES_DIR}/{RELEASE_FIXTURE_SOURCE}");
        assert_eq!(release_fixture(&source), None);
        assert_eq!(
            release_fixture("/system/tests/fixtures/programs/release"),
            None
        );
    }

    #[test]
    fn cold_names_are_distinct_short_names()
    {
        let names: std::collections::HashSet<[u8; 4]> = (0..COLD_NAMES).map(cold_name).collect();
        assert_eq!(names.len(), COLD_NAMES);
        assert_eq!(&cold_name(0), b"c000");
        assert_eq!(&cold_name(COLD_NAMES - 1), b"c191");
    }

    /// The record a staging of `set` writes, as xtask writes it.
    fn record(set: Set) -> String
    {
        if set.fixtures().is_empty()
        {
            return NONE.to_owned();
        }
        let names: Vec<&str> = set.fixtures().iter().map(|f| f.name()).collect();
        names.join(",")
    }

    // Defect caught: a set whose record svctest parses as another set, so a
    // phase of a staged fixture skips or one of an unstaged fixture runs.
    #[test]
    fn each_sets_record_declares_exactly_its_fixtures()
    {
        for set in Set::ALL
        {
            let declared = Declared::parse(&record(set)).unwrap();
            assert_eq!(declared, Declared::of(set.fixtures()), "{set:?}");
            for fixture in Fixture::ALL
            {
                assert_eq!(
                    declared.contains(fixture),
                    set.fixtures().contains(&fixture),
                    "{set:?} {fixture:?}"
                );
            }
        }
    }

    // Defect caught: a set whose staging stages crashd while it selects the
    // crash_endpoint phase, so the endpoint is taken and the phase checks only
    // the refusal, or a canonical set that stages none, so the crashd phases
    // find no core; or a selection svctest reads as naming another phase.
    #[test]
    fn only_the_sets_that_select_phases_stage_no_crashd()
    {
        for set in Set::ALL
        {
            let selects = matches!(set, Set::CrashEndpoint | Set::FsPersist);
            assert_eq!(set.stages_crashd(), !selects, "{set:?}");
            assert_eq!(set.phases().is_some(), selects, "{set:?}");
        }
        let selection = Set::CrashEndpoint.phases().unwrap();
        assert!(selects(selection, "crash_endpoint"));
        assert!(!selects(selection, "crash"));
        assert!(!selects(selection, "crash_endpoint_x"));
        assert!(selects("a,crash_endpoint", "crash_endpoint"));
        assert!(!crashd_staged(Some(selection)));
        assert!(crashd_staged(None));
        assert_eq!(
            CRASHD_STAGED_PATH,
            format!("/system/config/svcmgr/services/{CRASHD_RECIPE}")
        );
    }

    // Defect caught: two fixtures sharing a name or a recipe, or a recipe or
    // staged path naming another fixture than its name does.
    #[test]
    fn each_fixture_has_its_own_name_recipe_and_staged_path()
    {
        for fixture in Fixture::ALL
        {
            assert_eq!(Fixture::from_name(fixture.name()), Some(fixture));
            assert_eq!(fixture.recipe(), format!("{}.svc", fixture.name()));
            assert_eq!(
                fixture.staged_path(),
                format!("/system/config/svcmgr/services/{}", fixture.recipe())
            );
        }
        assert_eq!(Fixture::from_name(NONE), None);
    }

    // Defect caught: a record svctest cannot account for run as if it
    // declared a set, so a mistyped or hand-written record skips phases.
    #[test]
    fn a_record_that_is_no_set_is_refused()
    {
        assert_eq!(Declared::parse(""), Err(ParseError::Empty));
        assert_eq!(Declared::parse("memhog,"), Err(ParseError::Unknown("")));
        assert_eq!(
            Declared::parse("memhogg"),
            Err(ParseError::Unknown("memhogg"))
        );
        assert_eq!(
            Declared::parse("memhog stopsrc"),
            Err(ParseError::Unknown("memhog stopsrc"))
        );
        assert_eq!(
            Declared::parse("memhog,stopsrc,memhog"),
            Err(ParseError::Repeated(Fixture::Memhog))
        );
        assert_eq!(
            Declared::parse("none,memhog"),
            Err(ParseError::NoneBesideFixture)
        );
        assert_eq!(
            Declared::parse("memhog,none"),
            Err(ParseError::NoneBesideFixture)
        );
    }

    // Defect caught: a declared fixture whose recipe is not staged passing as
    // a skip, or a staged fixture the record omits running unaccounted for.
    #[test]
    fn the_image_must_stage_exactly_the_declared_fixtures()
    {
        let declared = Declared::of(&[Fixture::Memhog, Fixture::Stopsrc]);
        let found = |staged: &[Fixture]| -> Vec<Mismatch> {
            declared.mismatches(|f| staged.contains(&f)).collect()
        };
        assert_eq!(found(&[Fixture::Memhog, Fixture::Stopsrc]), []);
        assert_eq!(
            found(&[Fixture::Stopsrc]),
            [Mismatch::Missing(Fixture::Memhog)]
        );
        assert_eq!(
            found(&[Fixture::Crasher, Fixture::Memhog, Fixture::Stopsrc]),
            [Mismatch::Undeclared(Fixture::Crasher)]
        );
        assert_eq!(
            found(&[Fixture::CrasherBoot]),
            [
                Mismatch::Undeclared(Fixture::CrasherBoot),
                Mismatch::Missing(Fixture::Memhog),
                Mismatch::Missing(Fixture::Stopsrc)
            ]
        );
        assert!(
            Mismatch::Missing(Fixture::Memhog)
                .to_string()
                .contains("/system/config/svcmgr/services/memhog.svc")
        );
    }
}
