// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/fixtures/src/apps.rs

//! The services layer's test sets, which the build installs under
//! [`TEST_APPS_DIR`], each a signed set beside its store
//! (docs/application-model.md § Stores and sets), and the catalogue of the
//! apps they hold by identifier: the apps svctest's procmgr phases launch,
//! and the refusal fixtures, each broken as its [`AppDefect`] says. The
//! programs layer's test set, of the apps usertest launches, lies beside them
//! and is xtask's alone.
//!
//! The build writes every app of the catalogue, and only an image that holds
//! test features (a services-layer image or a test image, docs/testing.md §
//! Harnesses) holds a test set. The image check reads the catalogue to accept
//! a store entry that is broken exactly as its fixture lists and to refuse
//! every other broken one. svctest finds a fixture by its identifier: it reads
//! the row of that identifier from its set ([`TestSet::set_path`]), opens the
//! directory the row's seal hash names in the set's store
//! ([`TestSet::store_path`]), and creates from the fixture's entry with the
//! row's root pin, identifier and seal hash.

/// The directory of the test sets and their stores.
pub const TEST_APPS_DIR: &str = "/system/tests/apps";

/// A test set: a set at `<TEST_APPS_DIR>/<name>.set` and its store at
/// `<TEST_APPS_DIR>/<name>/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TestSet
{
    /// The apps svctest's procmgr phases launch, and every refusal fixture.
    Fixtures,
    /// A second set for the view service's composition refusals: an app that
    /// exports a command name [`TestSet::Fixtures`] exports, and a row naming
    /// an identifier of that set under another root pin.
    Composition,
}

impl TestSet
{
    /// Every test set.
    pub const ALL: [TestSet; 2] = [TestSet::Fixtures, TestSet::Composition];

    /// The set's name.
    #[must_use]
    pub const fn name(self) -> &'static str
    {
        match self
        {
            TestSet::Fixtures => "fixtures",
            TestSet::Composition => "composition",
        }
    }

    /// The set's install path.
    #[must_use]
    pub const fn set_path(self) -> &'static str
    {
        match self
        {
            TestSet::Fixtures => "/system/tests/apps/fixtures.set",
            TestSet::Composition => "/system/tests/apps/composition.set",
        }
    }

    /// The install path of the set's store.
    #[must_use]
    pub const fn store_path(self) -> &'static str
    {
        match self
        {
            TestSet::Fixtures => "/system/tests/apps/fixtures",
            TestSet::Composition => "/system/tests/apps/composition",
        }
    }
}

/// The app that reports its identity: entry [`IDENTITY_ENTRY`], callers
/// `any`, in [`TestSet::Fixtures`].
pub const IDENTITY_APP: &str = "test.seraph.identity";

/// The entry of [`IDENTITY_APP`], also its command name.
pub const IDENTITY_ENTRY: &str = "identity";

/// The seal path of [`IDENTITY_ENTRY`]'s executable: an app of one entry
/// runs `bin/<entry>`.
pub const IDENTITY_EXEC: &str = "bin/identity";

/// The interpreter app: entry [`INTERPRETER_ENTRY`], marked `interpreter`,
/// and entry [`PLAIN_ENTRY`], not marked.
pub const INTERPRETER_APP: &str = "test.seraph.interp";

/// The entry of [`INTERPRETER_APP`] marked `interpreter`.
pub const INTERPRETER_ENTRY: &str = "run";

/// The seal path of [`INTERPRETER_ENTRY`]'s executable, which an entry of
/// [`SCRIPT_APP`] runs.
pub const INTERPRETER_EXEC: &str = "bin/interp";

/// The entry of [`INTERPRETER_APP`] not marked `interpreter`.
pub const PLAIN_ENTRY: &str = "plain";

/// The interpreted app: entry [`SCRIPT_ENTRY`], interpreted by
/// ([`INTERPRETER_APP`], [`INTERPRETER_ENTRY`]) under the build's root.
pub const SCRIPT_APP: &str = "test.seraph.script";

/// The entry of [`SCRIPT_APP`].
pub const SCRIPT_ENTRY: &str = "script";

/// The app with a hidden entry: [`SHOWN_ENTRY`], and [`HIDDEN_ENTRY`],
/// hidden, which also carries `runs-unsealed`.
pub const HIDDEN_APP: &str = "test.seraph.hidden";

/// The unhidden entry of [`HIDDEN_APP`].
pub const SHOWN_ENTRY: &str = "shown";

/// The hidden entry of [`HIDDEN_APP`]: the leader of the services layer's
/// `job-leader` profile, a job root, whose `runs-unsealed` procmgr's
/// `CREATE_UNSEALED` therefore refuses, as it refuses every leader.
pub const HIDDEN_ENTRY: &str = "secret";

/// The seal path of [`HIDDEN_ENTRY`]'s executable.
pub const HIDDEN_EXEC: &str = "bin/hidden";

/// The app whose one entry, [`LEADER_ENTRY`], hidden, runs the `leader`
/// fixture: the leader of the services layer's `app-leader` profile, which
/// sessiond creates from the app's row of [`TestSet::Fixtures`].
pub const LEADER_APP: &str = "test.seraph.leader";

/// The hidden entry of [`LEADER_APP`], which declares `storage` and
/// `settings`: the session view serves the app leader its `/self`, its
/// container and its groups.
pub const LEADER_ENTRY: &str = "leader";

/// The app whose one entry, [`SERVER_ENTRY`], hidden, runs the `leader`
/// fixture and asks `files`, `home` and `temp`: the leader of the services
/// layer's `app-server` profile, which sessiond creates from the app's row of
/// [`TestSet::Fixtures`].
pub const SERVER_APP: &str = "test.seraph.server";

/// The hidden entry of [`SERVER_APP`].
pub const SERVER_ENTRY: &str = "server";

/// The group [`LEADER_APP`] names, which the session view serves its app
/// leader at `/groups/<group>`.
pub const LEADER_GROUP: &str = "test.seraph.leader.shared";

/// The data file of [`LEADER_APP`] of three blocks whose store copy has a
/// byte of block [`LEADER_CHANGED_BLOCK`] changed after the seal committed
/// it: the app leader reads its block 0 through its bundle and is refused
/// that block, which the view service checks against the seal (svctest's
/// sessiond phase), and the image check finds it changed.
pub const LEADER_CHANGED_FILE: &str = "share/changed";

/// The block of [`LEADER_CHANGED_FILE`] its store copy changes.
pub const LEADER_CHANGED_BLOCK: usize = 1;

/// The app with a second program-role file: entry [`SECOND_ENTRY`], and
/// [`SECOND_PROGRAM`], a program line no entry names. Its seal lists its
/// files in sub-listings, so a create of either reads its line from one.
pub const SECOND_APP: &str = "test.seraph.second";

/// The entry of [`SECOND_APP`].
pub const SECOND_ENTRY: &str = "main";

/// The seal path of [`SECOND_ENTRY`]'s executable.
pub const SECOND_EXEC: &str = "bin/main";

/// The second program-role file of [`SECOND_APP`].
pub const SECOND_PROGRAM: &str = "bin/helper";

/// The app whose one entry, [`AGENT_ENTRY`], carries `runs-unsealed`: a
/// process of it in a session whose profile sets `unsealed = yes`, below
/// the session's leader, creates agents through procmgr's `CREATE_UNSEALED`.
pub const AGENT_APP: &str = "test.seraph.agents";

/// The entry of [`AGENT_APP`].
pub const AGENT_ENTRY: &str = "unsealed";

/// The seal path of [`AGENT_ENTRY`]'s executable.
pub const AGENT_EXEC: &str = "bin/unsealed";

/// The app whose one entry, [`CRASHME_ENTRY`], shown, runs the `crashme`
/// fixture, which a session leader launches as a job by its path
/// (`/apps/<identifier>/bin/<exec>`), in [`TestSet::Fixtures`].
pub const CRASHME_APP: &str = "test.seraph.crashme";

/// The entry of [`CRASHME_APP`].
pub const CRASHME_ENTRY: &str = "crashme";

/// The seal path of [`CRASHME_ENTRY`]'s executable.
pub const CRASHME_EXEC: &str = "bin/crashme";

/// The app whose one entry, [`READER_ENTRY`], shown, runs the `leader`
/// fixture and asks `crashd.read` and `logd.read`: a session leader launches
/// it as a job by its path (`/apps/<identifier>/bin/<exec>`), and the launch
/// grants it each named capability the session's view holds and its image
/// grants name (svctest's sessiond phase, `session_crash`).
pub const READER_APP: &str = "test.seraph.reader";

/// The entry of [`READER_APP`].
pub const READER_ENTRY: &str = "reader";

/// The seal path of [`READER_ENTRY`]'s executable.
pub const READER_EXEC: &str = "bin/reader";

/// The control of the prefix fixtures, signed as they are under the
/// prefixed intermediate, with its identifier inside the prefix: it loads.
pub const PREFIXED_APP: &str = "test.seraph.prefixed.ok";

/// The entry of [`PREFIXED_APP`].
pub const PREFIXED_ENTRY: &str = "prefixed";

/// The prefix of the fixture intermediate the build's root certifies for the
/// app role alone, and of the prefix fixture key it certifies under its own
/// prefix: the key that signs [`PREFIXED_APP`] and the fixtures of
/// [`AppDefect::IdentifierOutsidePrefix`] and
/// [`AppDefect::GroupOutsidePrefix`].
pub const FIXTURE_PREFIX: &str = "test.seraph.prefixed";

/// The prefix of the prefix fixture key the fixture intermediate certifies
/// outside its own prefix: the key that signs the fixture of
/// [`AppDefect::PrefixNotUnder`].
pub const ELSEWHERE_PREFIX: &str = "test.seraph.elsewhere";

/// The app of [`TestSet::Composition`] that exports [`IDENTITY_ENTRY`] as a
/// command, as [`IDENTITY_APP`] does in [`TestSet::Fixtures`].
pub const COMMAND_TWIN_APP: &str = "test.seraph.composition.twin";

/// How a refusal fixture is broken, and so what refuses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AppDefect
{
    /// The seal is signed below the system floor; the app role is not bound by
    /// the floor, so it loads.
    BelowFloor,
    /// The executable differs from its line in one byte, its length kept, and
    /// no other app of the image has a line of its body: procmgr never
    /// retains a body of it, so every create reads the file and refuses it.
    ChangedFile,
    /// The executable differs from its line in one byte, its length kept, and
    /// its line's body is the program-modes binary's, the body of
    /// [`IDENTITY_APP`]'s executable: while procmgr retains that body, as after
    /// a create of that app, a create that may share runs it without reading
    /// the file, and one that may not reads the file and refuses it.
    ChangedShared,
    /// The executable is absent from the app's directory.
    MissingFile,
    /// The executable is one byte longer than its line.
    FileLength,
    /// The seal lists its lines in a sub-listing whose bytes differ from its
    /// reference.
    ListingHash,
    /// A line of the seal is in a role other than program or data.
    LineRole,
    /// The set's row names another root pin than the one the seal chains to.
    WrongPin,
    /// The set's row names another identifier than the seal's.
    WrongIdentifier,
    /// The set's row names a seal hash the seal in its store directory does
    /// not have.
    WrongSealHash,
    /// The entry's interpreter triple names an identifier no row of the set
    /// names.
    InterpreterUnnamed,
    /// The entry's interpreter triple names [`PLAIN_ENTRY`], which its seal
    /// does not mark `interpreter`.
    InterpreterUnmarked,
    /// The seal, signed under the prefixed intermediate, names an identifier
    /// outside its prefix.
    IdentifierOutsidePrefix,
    /// The seal, signed under the prefixed intermediate, names a group
    /// outside its prefix.
    GroupOutsidePrefix,
    /// The seal's signing key's certificate carries a prefix that does not lie
    /// under its intermediate's.
    PrefixNotUnder,
}

impl AppDefect
{
    /// Whether the fixture is signed under the build identity's fixture chain
    /// (the prefixed intermediate), which an identity xtask did not generate
    /// may lack: the build then writes no such fixture.
    #[must_use]
    pub const fn needs_fixture_chain(self) -> bool
    {
        matches!(
            self,
            AppDefect::IdentifierOutsidePrefix
                | AppDefect::GroupOutsidePrefix
                | AppDefect::PrefixNotUnder
        )
    }
}

/// A refusal fixture: the identifier its set's row names, the entry it is
/// created from, and how it is broken. Each is in [`TestSet::Fixtures`], and
/// each entry's name is its own, so no two apps of the set export one command
/// name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppFixture
{
    /// The identifier of its row.
    pub identifier: &'static str,
    /// The entry it is created from.
    pub entry: &'static str,
    /// How it is broken.
    pub defect: AppDefect,
}

/// The identifier the seal of the [`AppDefect::WrongIdentifier`] fixture
/// names, which its row does not.
pub const WRONG_IDENTIFIER_SEAL: &str = "test.seraph.refuse.not-this";

/// The identifier the [`AppDefect::InterpreterUnnamed`] fixture's triple
/// names, which no row names.
pub const UNNAMED_INTERPRETER: &str = "test.seraph.absent";

/// The group outside the prefix that the [`AppDefect::GroupOutsidePrefix`]
/// fixture's seal names.
pub const OUTSIDE_GROUP: &str = "test.seraph.other";

/// The refusal fixtures, one of each defect.
pub const APP_FIXTURES: [AppFixture; 15] = [
    AppFixture {
        identifier: "test.seraph.refuse.below-floor",
        entry: "below-floor",
        defect: AppDefect::BelowFloor,
    },
    AppFixture {
        identifier: "test.seraph.refuse.changed",
        entry: "changed",
        defect: AppDefect::ChangedFile,
    },
    AppFixture {
        identifier: "test.seraph.refuse.changed-shared",
        entry: "changed-shared",
        defect: AppDefect::ChangedShared,
    },
    AppFixture {
        identifier: "test.seraph.refuse.missing",
        entry: "missing",
        defect: AppDefect::MissingFile,
    },
    AppFixture {
        identifier: "test.seraph.refuse.length",
        entry: "length",
        defect: AppDefect::FileLength,
    },
    AppFixture {
        identifier: "test.seraph.refuse.sub-listing",
        entry: "sub-listing",
        defect: AppDefect::ListingHash,
    },
    AppFixture {
        identifier: "test.seraph.refuse.line-role",
        entry: "line-role",
        defect: AppDefect::LineRole,
    },
    AppFixture {
        identifier: "test.seraph.refuse.wrong-pin",
        entry: "wrong-pin",
        defect: AppDefect::WrongPin,
    },
    AppFixture {
        identifier: "test.seraph.refuse.wrong-identifier",
        entry: "wrong-identifier",
        defect: AppDefect::WrongIdentifier,
    },
    AppFixture {
        identifier: "test.seraph.refuse.wrong-seal-hash",
        entry: "wrong-seal-hash",
        defect: AppDefect::WrongSealHash,
    },
    AppFixture {
        identifier: "test.seraph.refuse.interp-unnamed",
        entry: "interp-unnamed",
        defect: AppDefect::InterpreterUnnamed,
    },
    AppFixture {
        identifier: "test.seraph.refuse.interp-unmarked",
        entry: "interp-unmarked",
        defect: AppDefect::InterpreterUnmarked,
    },
    AppFixture {
        identifier: "test.seraph.outside",
        entry: "outside",
        defect: AppDefect::IdentifierOutsidePrefix,
    },
    AppFixture {
        identifier: "test.seraph.prefixed.group",
        entry: "group",
        defect: AppDefect::GroupOutsidePrefix,
    },
    AppFixture {
        identifier: "test.seraph.elsewhere.key",
        entry: "key",
        defect: AppDefect::PrefixNotUnder,
    },
];

/// Whether a set holds the row of `identifier` only when the build identity
/// holds the fixture chain's keys: [`PREFIXED_APP`], and each fixture whose
/// defect [`AppDefect::needs_fixture_chain`]. A pack under an identity
/// without them writes none of these rows, and svctest skips their reads.
#[must_use]
pub fn needs_fixture_chain(identifier: &str) -> bool
{
    identifier == PREFIXED_APP
        || app_fixture(identifier).is_some_and(|fixture| fixture.defect.needs_fixture_chain())
}

/// The refusal fixture whose row names `identifier`, if any.
#[must_use]
pub fn app_fixture(identifier: &str) -> Option<AppFixture>
{
    APP_FIXTURES
        .into_iter()
        .find(|fixture| fixture.identifier == identifier)
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: svctest taking an app a pack writes only under the
    // fixture chain for one every pack writes, so a boot under an identity
    // without the chain's keys fails; or the reverse, so a set lacking an app
    // every pack writes passes.
    #[test]
    fn the_fixture_chain_signs_the_prefixed_control_and_the_prefix_fixtures()
    {
        assert!(needs_fixture_chain(PREFIXED_APP));
        for fixture in APP_FIXTURES
        {
            assert_eq!(
                needs_fixture_chain(fixture.identifier),
                fixture.defect.needs_fixture_chain(),
                "{fixture:?}"
            );
        }
        for app in [
            IDENTITY_APP,
            INTERPRETER_APP,
            SCRIPT_APP,
            HIDDEN_APP,
            LEADER_APP,
            SERVER_APP,
            SECOND_APP,
            CRASHME_APP,
            READER_APP,
        ]
        {
            assert!(!needs_fixture_chain(app), "{app}");
        }
    }

    // Defect caught: two fixtures of one defect, one identifier or one entry
    // name, so the
    // image check or svctest takes one fixture for another; or a fixture's
    // identifier outside the reserved test form.
    #[test]
    fn each_fixture_has_its_own_identifier_and_defect_under_the_test_names()
    {
        let identifiers: std::collections::HashSet<_> =
            APP_FIXTURES.iter().map(|f| f.identifier).collect();
        let defects: std::collections::HashSet<_> = APP_FIXTURES.iter().map(|f| f.defect).collect();
        let entries: std::collections::HashSet<_> = APP_FIXTURES.iter().map(|f| f.entry).collect();
        assert_eq!(identifiers.len(), APP_FIXTURES.len());
        assert_eq!(entries.len(), APP_FIXTURES.len());
        assert_eq!(defects.len(), APP_FIXTURES.len());
        for fixture in APP_FIXTURES
        {
            assert!(
                fixture.identifier.starts_with("test.seraph."),
                "{fixture:?}"
            );
            assert_eq!(app_fixture(fixture.identifier), Some(fixture));
        }
        assert_eq!(app_fixture(IDENTITY_APP), None);
    }

    // Defect caught: a set's set file or store outside the test sets'
    // directory, where the image's install rows would not give it the test
    // role.
    #[test]
    fn every_test_set_lies_in_the_test_apps_directory()
    {
        for set in TestSet::ALL
        {
            let dir = format!("{TEST_APPS_DIR}/{}", set.name());
            assert_eq!(set.store_path(), dir);
            assert_eq!(set.set_path(), format!("{dir}.set"));
        }
    }
}
