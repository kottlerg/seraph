// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/fixtures/src/statements.rs

//! The test statement and the refusal statements: the provisioning
//! statement the build writes under `/data/machine/config/` into every image
//! that holds the test features, and the statements under [`REFUSALS_DIR`],
//! which svctest's `procmgr_trust` phase opens through procmgr's
//! verified-index handle (docs/signing.md § Scopes;
//! services/procmgr/docs/ipc-interface.md § Label 54: `OPEN_INDEX`): procmgr
//! refuses the index of [`UNSIGNED`], [`WRONG_ROLE`] and [`BOOT_ROLE`], and
//! opens that of [`LOCAL_SIGNED`] and [`BUILD_SIGNED`] under the roots that
//! admit each. Beside them lie [`OLDER`] and [`BAD_USAGE`], whose indexes
//! procmgr opens and which svctest's `session_trust` phase puts in place of
//! the test statement, as it does [`UNSIGNED`]'s index.
//!
//! The test statement's index, of [`SEQUENCE`], is signed by the build's key
//! in the machine-configuration role under `/data/machine/config/index`. It
//! names the files of the sections below, the machine set [`SET_NAME`], which
//! holds one row, the machine app [`MACHINE_APP`], and the trust file
//! [`TRUST_NAME`], whose root is the machine test root, a key no store holds,
//! which seals that app. So the app verifies only in a process tree given the
//! statement's roots. The services layer's image policy admits the build's
//! root for it, and svctest's `session_trust` phase opens sessions led by the
//! machine app. The build writes the statement only when its signing identity
//! holds the machine test root, as one xtask generates always does, and the
//! phase skips when the image holds none.
//!
//! The statement also sets the section `profiles`: six machine profiles, each
//! a file [`PROFILES_DIR`]`/<name>.profile`, which svctest's `machine_config`
//! phase has sessiond read through its configuration reader
//! (`sessiond_labels::READ_STATEMENT`). sessiond takes three, each with the
//! owner that the owner registry the build writes beside the statement
//! records for it: [`OWNED_PROFILE`] ([`OWNED_OWNER`]), [`SERVER_PROFILE`]
//! ([`SERVER_OWNER`]) and [`CLIENT_PROFILE`] ([`CLIENT_OWNER`]). It refuses
//! three: [`DAMAGED_PROFILE`], which the registry's damaged record refuses;
//! [`CEILING_PROFILE`], which sets a key image policy's
//! `machine-config.profile-fields` does not name; and
//! [`IMAGE_NAMED_PROFILE`], an image profile's name. And it sets the section
//! `grants`: the machine grants of [`OWNED_PROFILE`], a file
//! [`GRANTS_DIR`]`/<name>.grants` ([`OWNED_GRANTS`]), which the view service
//! of a session of that profile takes under the grants ceiling the build
//! writes beside image policy ([`GRANTS_CEILING`]). Its spaces file
//! [`SPACES_NAME`] ([`STATEMENT_SPACES`]) defines three spaces, of which a
//! view holds [`SPACE`] alone.

/// The test statement's directory, the machine's provisioning statement's.
pub const CONFIG_DIR: &str = "/data/machine/config";

/// The machine store, which holds the machine app.
pub const STORE_DIR: &str = "/data/machine/apps";

/// The test statement's `sequence`, its index's and its machine set's.
pub const SEQUENCE: u64 = 2;

/// The machine set's name in the statement's index.
pub const SET_NAME: &str = "apps.set";

/// The trust file's name in the statement's index.
pub const TRUST_NAME: &str = "trust/machine-test";

/// The trust file's label.
pub const TRUST_LABEL: &str = "machine test root";

/// The machine app, sealed by the machine test root: the entry
/// [`MACHINE_ENTRY`], callers `any`, whose program is `program-modes`'s, and
/// the hidden entry [`MACHINE_LEADER_ENTRY`], whose program is the `leader`
/// fixture's.
pub const MACHINE_APP: &str = "test.seraph.machine";

/// The machine app's entry.
pub const MACHINE_ENTRY: &str = "machine";

/// The machine app's hidden entry, which leads the sessions of
/// [`MACHINE_PROFILE`] and [`UNADMITTED_PROFILE`].
pub const MACHINE_LEADER_ENTRY: &str = "leader";

/// The services layer's profile led by the machine app, which names no set:
/// its view composes the machine app from the machine set alone.
pub const MACHINE_PROFILE: &str = "machine-leader";

/// The services layer's profile led by the machine app, which names
/// [`IMAGE_SET`]: its view composes the machine app with no machine set, so
/// a session of it whose statement was refused shows the app refused in a
/// tree that holds no machine root.
pub const UNADMITTED_PROFILE: &str = "machine-unadmitted";

/// The services layer's profile led by the machine app, which names
/// [`IMAGE_SET`] and whose `trust` rule excludes the machine scope: its
/// session reads none of the statement, so its tree holds no machine root,
/// and its view refuses the machine app's row.
pub const EXCLUDED_PROFILE: &str = "machine-excluded";

/// The services layer's profile led by the leader fixture's app, which names
/// the fixtures set and [`IMAGE_SET`] and whose `trust` rule names the
/// system scope alone: its view lists the fixtures set's apps and not the
/// machine app.
pub const SYSTEM_TRUST_PROFILE: &str = "system-trust";

/// The label of the root of a signing identity xtask generates, the boot
/// store's anchor, which seals the fixtures set's apps. The test statement
/// is written only under such an identity, so a phase that finds it may
/// expect this label of an image app's root.
pub const BUILD_ROOT_LABEL: &str = "local build root";

/// The machine set's rows signed as an image set, in the configuration role
/// under this install path, beside the machine store, which is its store.
pub const IMAGE_SET: &str = "/data/machine/apps.set";

/// The directory of the refusal statements, each a directory of its own.
pub const REFUSALS_DIR: &str = "/system/tests/statements";

/// A statement whose index carries no signature.
pub const UNSIGNED: &str = "unsigned";

/// A statement whose index is signed in the configuration role, not the
/// machine-configuration role: procmgr refuses to open it.
pub const WRONG_ROLE: &str = "wrong-role";

/// A statement whose index is signed in the boot-configuration role, not the
/// machine-configuration role: procmgr refuses to open it.
pub const BOOT_ROLE: &str = "boot-role";

/// A statement whose index and one file, [`LOCAL_PIN_NAME`], the machine
/// local test root signs as a root, which svctest's image enrols marked
/// `MACHINE_LOCAL` by a trust request: opened under `local` alone, procmgr
/// admits it, the root's pin its verifier.
pub const LOCAL_SIGNED: &str = "local-signed";

/// [`LOCAL_SIGNED`] signed by the build's key in its place: opened under
/// `local` alone, procmgr refuses it `NOT_ADMITTED`.
pub const BUILD_SIGNED: &str = "build-signed";

/// The one file of [`LOCAL_SIGNED`] and [`BUILD_SIGNED`], in their indexes:
/// the machine local test root's pin, as 128 lower-case hex digits and a
/// newline.
pub const LOCAL_PIN_NAME: &str = "local.pin";

/// The directory of the test statement's machine profiles, in its index.
pub const PROFILES_DIR: &str = "profiles";

/// The test statement's machine profile that sessiond takes: led by the
/// leader fixture's app, its body [`PROFILE_TEXT`], whose keys are all among
/// those [`PROFILE_FIELDS`] names, and bound to the services layer's
/// interface.
pub const OWNED_PROFILE: &str = "machine-owned";

/// The owner the build's owner registry records for [`OWNED_PROFILE`] under
/// the build's root, which verifies the test statement.
pub const OWNED_OWNER: [u8; 16] = *b"svctest-machine1";

/// The test statement's machine server: started when the statement is
/// applied, it declares the endpoint `echo` and admits [`CLIENT_PROFILE`],
/// of another owner, by its own `clients`, which is the statement's
/// admission of that client.
pub const SERVER_PROFILE: &str = "machine-server";

/// The owner the build's owner registry records for [`SERVER_PROFILE`].
pub const SERVER_OWNER: [u8; 16] = *b"svctest-server01";

/// The test statement's machine client of [`SERVER_PROFILE`]'s endpoint
/// `echo`, of an owner other than the server's, bound to the services
/// layer's interface.
pub const CLIENT_PROFILE: &str = "machine-client";

/// The owner the build's owner registry records for [`CLIENT_PROFILE`].
pub const CLIENT_OWNER: [u8; 16] = *b"svctest-client01";

/// The name under which [`CLIENT_PROFILE`]'s leader holds its SEND on
/// [`SERVER_PROFILE`]'s endpoint.
pub const SERVED_NAME: &str = "machine-server:echo";

/// The body of [`SERVER_PROFILE`].
pub const SERVER_TEXT: &str = "leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
preset = server
start = boot
endpoints = echo:0+1
clients = machine-client
memory_max = 128M
services_share = 8M
";

/// The body of [`CLIENT_PROFILE`].
pub const CLIENT_TEXT: &str = "leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
uses = machine-server:echo:0
memory_max = 128M
services_share = 8M
";

/// The test statement's machine profile that no record of the build's owner
/// registry names, which also holds a damaged record: sessiond refuses it,
/// since the damaged record may be its own.
pub const DAMAGED_PROFILE: &str = "machine-damaged";

/// The test statement's machine profile that also sets `debug_opt_out`, a key
/// [`PROFILE_FIELDS`] does not name: sessiond refuses it.
pub const CEILING_PROFILE: &str = "machine-ceiling";

/// The test statement's machine profile named as one of the services layer's
/// image profiles: sessiond refuses it.
pub const IMAGE_NAMED_PROFILE: &str = "operator";

/// The directory of the test statement's machine grants, in its index
/// (`sessiond_config::STATEMENT_GRANTS_DIR`).
pub const GRANTS_DIR: &str = "grants";

/// The machine grants of [`OWNED_PROFILE`]: a line for the leader fixture's
/// app, which [`GRANTS_CEILING`] bounds in the system scope, and a line for
/// [`MACHINE_APP`]'s entry [`MACHINE_ENTRY`], which it bounds in neither
/// scope, so the view service logs it as giving no ask
/// ([`UNBOUNDED_GRANT`]).
pub const OWNED_GRANTS: &str = "grant = test.seraph.leader leader files
grant = test.seraph.machine machine files
";

/// The identifier and entry of the line of [`OWNED_GRANTS`] that
/// [`GRANTS_CEILING`] bounds in neither scope, as the view service's log
/// names them.
pub const UNBOUNDED_GRANT: &str = "test.seraph.machine machine";

/// Image policy's grants ceiling (`sessiond_config::MACHINE_GRANTS_PATH`),
/// which the build writes beside the lines that admit the test statement: a
/// `grant` line bounding the leader fixture's app in the system scope and a
/// `machine-grant` line bounding [`MACHINE_APP`]'s hidden entry
/// [`MACHINE_LEADER_ENTRY`] in the machine scope.
pub const GRANTS_CEILING: &str = "grant = test.seraph.leader leader files
machine-grant = test.seraph.machine leader pty
";

/// The keys image policy's `machine-config.profile-fields` admits, in its
/// order.
pub const PROFILE_FIELDS: &str =
    "clients endpoints leader memory_max preset services_share sets start uses";

/// The body of [`OWNED_PROFILE`], [`DAMAGED_PROFILE`] and
/// [`IMAGE_NAMED_PROFILE`].
pub const PROFILE_TEXT: &str = "leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
memory_max = 128M
services_share = 8M
";

/// The body of [`CEILING_PROFILE`].
pub const CEILING_TEXT: &str = "leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
memory_max = 128M
services_share = 8M
debug_opt_out = yes
";

/// The test statement's spaces file, in its index
/// (`sessiond_config::STATEMENT_SPACES_NAME`).
pub const SPACES_NAME: &str = "spaces.conf";

/// The test statement's space that sessiond takes, granted to
/// [`OWNED_PROFILE`] for read and write: its session's view holds it at
/// `/spaces/<name>`.
pub const SPACE: &str = "machine-files";

/// The owner the build's owner registry records for [`SPACE`] under the
/// build's root, which verifies the test statement.
pub const SPACE_OWNER: [u8; 16] = *b"svctest-space-01";

/// The test statement's space that the image's spaces file
/// ([`IMAGE_SPACES`]) also defines: sessiond refuses the statement's, and
/// no view holds it.
pub const IMAGE_SPACE: &str = "machine-image";

/// The test statement's space granted only to [`DAMAGED_PROFILE`], which
/// sessiond refuses: no profile taken holds it, and no view holds it.
pub const UNHELD_SPACE: &str = "machine-unheld";

/// The test statement's spaces file: [`SPACE`], [`IMAGE_SPACE`] and
/// [`UNHELD_SPACE`].
pub const STATEMENT_SPACES: &str = "space = machine-files machine-owned
space = machine-image machine-owned
space = machine-unheld machine-damaged
";

/// The image's spaces file (`sessiond_config::SPACES_PATH`), which the build
/// writes beside the lines that admit the test statement: [`IMAGE_SPACE`],
/// granted to the services layer's image profile `operator`. No record of
/// the build's owner registry names it, which also holds a damaged record,
/// so sessiond refuses it for want of an owner; its name stays the image's,
/// and the statement's space of that name is refused.
pub const IMAGE_SPACES: &str = "space = machine-image operator
";

/// The owner registry the build writes beside the test statement
/// (`sessiond_owners::PATH`): a record of [`OWNED_OWNER`] for
/// [`OWNED_PROFILE`], one of [`SERVER_OWNER`] for [`SERVER_PROFILE`], one
/// of [`CLIENT_OWNER`] for [`CLIENT_PROFILE`], a record of [`SPACE_OWNER`]
/// for [`SPACE`], then one damaged record.
pub const REGISTRY_RECORDS: usize = 5;

/// The test statement of [`OLDER_SEQUENCE`]: its files, signed as the test
/// statement's are, under their install paths in [`CONFIG_DIR`], so svctest
/// puts it in place of the test statement.
pub const OLDER: &str = "older";

/// The `sequence` of [`OLDER`], its index's and its machine set's: below
/// [`SEQUENCE`].
pub const OLDER_SEQUENCE: u64 = 1;

/// A statement, signed as the test statement is, whose one file, its trust
/// file [`TRUST_NAME`], holds the machine test root for the app and data
/// roles, which no trust file may hold: procmgr opens its index and refuses
/// `TRUST_EXTEND` through it `TRUST_REFUSED`.
pub const BAD_USAGE: &str = "bad-usage";
