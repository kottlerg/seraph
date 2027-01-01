// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/published_names.rs

//! Well-known names published into svcmgr's discovery registry.
//!
//! Centralised so the publisher (`svcmgr`, post-handover — from source
//! caps init endows it in the handover endowment, plus each provider's
//! `provides` names) and consumers (`svcmgr` resolving each `.svc`'s
//! `seed = ...` list during launch, and any process via
//! `QUERY_ENDPOINT`) share the exact spelling. A typo on either side
//! leaks out as `svcmgr_errors::UNKNOWN_NAME` rather than
//! `INSUFFICIENT_CAPS`.
//!
//! Names are FS-driver- and platform-agnostic by design: swapping the
//! root filesystem from fatfs to e.g. ext4, or replacing pwrmgr's
//! platform shutdown source, changes only the publisher's local
//! derivation, not the published name nor any consumer.
//!
//! A name whose cap carries authority is seed-only: `rootfs.root`, the
//! `devmgr.*` names, [`published_names::VFSD_MOUNT`](crate::published_names::VFSD_MOUNT),
//! [`published_names::VFSD_SWAP`](crate::published_names::VFSD_SWAP),
//! [`published_names::MEMMGR_SWAP`](crate::published_names::MEMMGR_SWAP),
//! [`published_names::MEMMGR_HOLD`](crate::published_names::MEMMGR_HOLD),
//! [`published_names::LOGD_QUERY`](crate::published_names::LOGD_QUERY),
//! [`published_names::LOGD_FOLLOW`](crate::published_names::LOGD_FOLLOW),
//! [`published_names::LOGD_CONTROL`](crate::published_names::LOGD_CONTROL),
//! [`published_names::LOGD_FLUSH`](crate::published_names::LOGD_FLUSH),
//! the session minters
//! [`published_names::VFSD_SESSIONS`](crate::published_names::VFSD_SESSIONS),
//! [`published_names::VFSD_SESSIONS_TEST`](crate::published_names::VFSD_SESSIONS_TEST),
//! [`published_names::LOGD_SESSIONS`](crate::published_names::LOGD_SESSIONS) and
//! [`published_names::LOGD_SESSIONS_TEST`](crate::published_names::LOGD_SESSIONS_TEST), and
//! each provider name whose badge has a bit from 48 to 63 set (a kind or a
//! right) or whose entry carries `:grant` (today the entries carrying a right,
//! `pwrmgr.shutdown`, `pwrmgr.shutdown.test`, `pwrmgr.suspend`, `acpid.power`,
//! `acpid.power.test`, `sessiond.operator`, `sessiond.console`,
//! `sessiond.shutdown` and `crashd.core`, and the right-less
//! [`published_names::SWAPD_RESTORE`](crate::published_names::SWAPD_RESTORE),
//! `timed.test` and `stopsrc.ctl.test`, which carry `:grant`) resolve only
//! through a recipe's `seed = ...` line, and `QUERY_ENDPOINT` answers them
//! `UNKNOWN_NAME`. A client-kind entry with no rights, such as
//! `stopsrc.ctl:client` in an svctest image, is public. A name resolves to a
//! SEND without `GRANT`, apart from
//! [`published_names::DEVMGR_BIND`](crate::published_names::DEVMGR_BIND),
//! which its seeds receive with `GRANT`, since `devmgr_labels::BIND_DRIVERS`
//! moves a cap to devmgr,
//! [`published_names::MEMMGR_SWAP`](crate::published_names::MEMMGR_SWAP)
//! and
//! [`published_names::MEMMGR_HOLD`](crate::published_names::MEMMGR_HOLD),
//! whose seeds move caps to memmgr,
//! [`published_names::VFSD_SESSIONS`](crate::published_names::VFSD_SESSIONS)
//! and
//! [`published_names::VFSD_SESSIONS_TEST`](crate::published_names::VFSD_SESSIONS_TEST),
//! whose seeds move caps to vfsd (`OPEN_SESSION`, `WATCH_OWNERS`),
//! [`published_names::LOGD_SESSIONS`](crate::published_names::LOGD_SESSIONS)
//! and
//! [`published_names::LOGD_SESSIONS_TEST`](crate::published_names::LOGD_SESSIONS_TEST),
//! whose seeds move a session's receive side to logd (`OPEN_SESSION`),
//! [`published_names::LOGD_QUERY`](crate::published_names::LOGD_QUERY) and
//! [`published_names::LOGD_FOLLOW`](crate::published_names::LOGD_FOLLOW),
//! whose seeds move a subscription's signal to logd, and `sessiond.operator`,
//! `sessiond.console` and `crashd.core` (entries with `:grant`), whose seeds
//! move caps to sessiond and crashd, and `acpid.power.test`,
//! [`published_names::SWAPD_RESTORE`](crate::published_names::SWAPD_RESTORE),
//! `pwrmgr.shutdown.test`, `timed.test` and `stopsrc.ctl.test`, whose test
//! seeds send caps the provider's gate deletes; `QUERY_ENDPOINT` never
//! yields `GRANT`.
//! [`published_names::VFSD_DENY`](crate::published_names::VFSD_DENY) carries
//! no authority but is seed-only too, as svctest's test twin, and so is
//! [`published_names::SVCMGR_GRANT`](crate::published_names::SVCMGR_GRANT),
//! whose seeds keep `GRANT`. `svcmgr`, `timed`, any name published through
//! [`svcmgr_labels::PUBLISH_ENDPOINT`](crate::svcmgr_labels::PUBLISH_ENDPOINT),
//! and `pwrmgr.deny` and `acpid.deny`, which only an svctest image or a test
//! image publishes, `sessiond.deny`, which only an svctest or ubench image
//! publishes, and `crashd.deny`, which only an svctest image publishes, are
//! public (services/svcmgr/docs/ipc-interface.md § Label 4).

/// Badged SEND on vfsd's namespace endpoint at its synthetic root:
/// the namespace root, which crosses mounts. The fs drivers behind
/// it are opaque to consumers.
pub const ROOTFS_ROOT: &[u8] = b"rootfs.root";

/// SEND on pwrmgr's service endpoint with a client badge carrying
/// `pwrmgr_labels::SHUTDOWN_AUTHORITY`. Seed-only: consumers needing power-off authority
/// seed this name and call [`pwrmgr_labels::SHUTDOWN`] /
/// [`pwrmgr_labels::REBOOT`] through the returned cap.
pub const PWRMGR_SHUTDOWN: &[u8] = b"pwrmgr.shutdown";

/// SEND on pwrmgr's service endpoint with a client badge carrying
/// `pwrmgr_labels::SUSPEND_AUTHORITY` alone: its holder may have the machine
/// sleep ([`pwrmgr_labels::SUSPEND`]), and neither power it off nor reset it.
/// Seed-only, and seeded only by svctest and by test fixtures: no shipped
/// recipe holds it (xtask/src/layers.rs).
pub const PWRMGR_SUSPEND: &[u8] = b"pwrmgr.suspend";

/// No-authority SEND on pwrmgr's service endpoint: a client badge with no
/// right. Used by negative tests (e.g. svctest's `pwrmgr_gate`) that
/// need a cap pointing at pwrmgr without a right to verify the
/// authority gate rejects it.
pub const PWRMGR_DENY: &[u8] = b"pwrmgr.deny";

/// `SEND|GRANT` on pwrmgr's service endpoint with the badge of
/// [`PWRMGR_SHUTDOWN`]: the test twin through which svctest sends requests that
/// pwrmgr's gate refuses for their words or capabilities, checks it makes only
/// of a badge carrying the right. Published only by pwrmgr's test recipe, in an
/// svctest or test image; seed-only, and seeded only by svctest.
pub const PWRMGR_SHUTDOWN_TEST: &[u8] = b"pwrmgr.shutdown.test";

/// `SEND|GRANT` on timed's service endpoint with a client badge carrying no
/// right: the test twin through which svctest sends requests whose
/// capabilities timed's gate deletes. Published only by timed's test recipe, in
/// an svctest image; seed-only, and seeded only by svctest.
pub const TIMED_TEST: &[u8] = b"timed.test";

/// SEND on svcmgr's own service endpoint. Consumers resolve this
/// when they need to call into svcmgr beyond the per-process
/// `service_registry_cap` (today: crasher's `seed = svcmgr`).
pub const SVCMGR: &[u8] = b"svcmgr";

/// SEND on devmgr's registry endpoint with a client badge carrying
/// `REGISTRY_QUERY_AUTHORITY`: the `QUERY_ACPI_TABLE` surface, which reaches no device
/// driver (a driver is reached through its class's
/// [`DEVMGR_CLASS_PREFIX`] publication). svcmgr publishes it seed-only,
/// post-handover, from the devmgr-registry source cap init endows it
/// with; the badge is preserved through svcmgr's plain `cap_derive` in
/// `registry_lookup_derived`.
pub const DEVMGR_REGISTRY: &[u8] = b"devmgr.registry";

/// Prefix of the names svcmgr publishes devmgr's class SENDs under:
/// `devmgr.class.<stem>`, one for each class file of
/// `/system/config/devmgr/classes/`. Each seed is a SEND on devmgr's registry
/// endpoint with the badge `devmgr_labels::MINT_CLASS_SEND` returns for the
/// class with the rights its file grants, and a holder number of its own
/// (`devmgr_labels::class_badge`). Seed-only: a service reaches a class's drivers
/// only when its definition seeds the class's name, or, for logd, when
/// svcmgr fills its bootstrap slots from them.
pub const DEVMGR_CLASS_PREFIX: &[u8] = b"devmgr.class.";

/// SEND on devmgr's registry endpoint with a client badge carrying
/// `REGISTRY_QUERY_AUTHORITY` and `SHUTDOWN_DEVICE_AUTHORITY`: the
/// `devmgr.registry` surface plus `QUERY_SHUTDOWN_DEVICE`. Seed-only and
/// seeded only by pwrmgr, which acquires the RISC-V SBI shutdown
/// authority through it.
pub const DEVMGR_SHUTDOWN: &[u8] = b"devmgr.shutdown";

/// SEND on devmgr's registry endpoint with a client badge carrying
/// `REGISTRY_QUERY_AUTHORITY` and `BIND_AUTHORITY`: the `devmgr.registry`
/// surface plus `devmgr_labels::BIND_DRIVERS`, which binds the drivers of
/// a directory the caller names to the devices still unbound. Seed-only
/// and seeded only by svctest, which binds the test fixtures of
/// `/system/tests/drivers/` through it.
pub const DEVMGR_BIND: &[u8] = b"devmgr.bind";

/// SEND on devmgr's registry endpoint with a client badge carrying
/// `REGISTRY_QUERY_AUTHORITY` and `ACPI_AUTHORITY`: the `devmgr.registry`
/// surface plus the labels through which acpid acquires its register
/// blocks, regions and configuration-space accesses, pushes its results,
/// and posts the firmware's hotplug events, each of which has devmgr run
/// a slot's add or removal job (`devmgr_labels::ACPI_AUTHORITY`).
/// Seed-only and seeded only by acpid.
pub const DEVMGR_ACPI: &[u8] = b"devmgr.acpi";

/// SEND on devmgr's registry endpoint with a client badge carrying
/// `devmgr_labels::SLEEP_AUTHORITY` alone: the steps of a system sleep's
/// device phase, which withdraw, suspend and resume the machine's drivers
/// (`devmgr_labels::SLEEP_STEP`, docs/power-management.md § Devices).
/// Seed-only and seeded by pwrmgr, which takes the machine through a sleep,
/// and, in an svctest image, by svctest's recipe, whose `devmgr_sleep` phase
/// takes the whole device phase, and by that of its `device-sleep` role.
pub const DEVMGR_SLEEP: &[u8] = b"devmgr.sleep";

/// SEND on devmgr's registry endpoint with a client badge carrying
/// `devmgr_labels::PHASE_QUERY` alone: whether a system sleep holds the disks
/// (`devmgr_labels::QUERY_DEVICE_PHASE`), and no other label. Seed-only, for a
/// client that bounds its waits on a server of files (shared/held-disk). vfsd,
/// which svcmgr does not start, has its own from init.
pub const DEVMGR_PHASE: &[u8] = b"devmgr.phase";

/// SEND on acpid's service endpoint with a client badge carrying
/// `acpid_labels::POWER_AUTHORITY`: `acpid_labels::SLEEP`, `acpid_labels::QUERY_SLEEP`,
/// `acpid_labels::RESET` and `acpid_labels::WAIT_EVENT`. Seed-only and seeded
/// only by pwrmgr.
pub const ACPID_POWER: &[u8] = b"acpid.power";

/// SEND on acpid's service endpoint with a client badge carrying no
/// right, so acpid's gate refuses it: the public negative-test twin
/// of [`ACPID_POWER`], which svctest resolves through `QUERY_ENDPOINT`.
pub const ACPID_DENY: &[u8] = b"acpid.deny";

/// `SEND|GRANT` on acpid's service endpoint with the badge of
/// [`ACPID_POWER`]: the test twin through which svctest sends requests that
/// acpid's gate refuses for their words or capabilities, checks it makes only
/// of a badge carrying the right. Published only by acpid's test recipe, in an
/// svctest or test image; seed-only, and seeded only by svctest.
pub const ACPID_POWER_TEST: &[u8] = b"acpid.power.test";

/// SEND on vfsd's service endpoint badged
/// `vfsd_labels::MOUNT_AUTHORITY` alone: the `MOUNT` surface, without
/// `GET_SYSTEM_ROOT_CAP`. Seed-only, seeded by svctest, whose vfsd phases
/// drive `MOUNT`'s rejection paths, and by the hotplug-check disk fixture's
/// recipe, whose fixture mounts the hot-added disk's data partition through it.
pub const VFSD_MOUNT: &[u8] = b"vfsd.mount";

/// SEND on vfsd's service endpoint badged `vfsd_labels::DENY_BADGE`, a
/// client badge with no rights: the negative-test twin of [`VFSD_MOUNT`].
/// Seed-only and seeded only by svctest.
pub const VFSD_DENY: &[u8] = b"vfsd.deny";

/// `SEND|GRANT` on svcmgr's service endpoint badged
/// `svcmgr_labels::PUBLISHED_SEND_BADGE`, the published [`SVCMGR`] SEND's
/// badge, a client badge with no rights: a request through it can carry caps,
/// which svcmgr deletes on every label. Seed-only, its seeds keeping
/// `GRANT`, and seeded only by svctest, whose stray-cap phase drives that
/// deletion.
pub const SVCMGR_GRANT: &[u8] = b"svcmgr.grant";

/// SEND on vfsd's service endpoint badged
/// `vfsd_labels::SWAP_AUTHORITY` alone: the `GET_SWAP_PARTITION`
/// surface. Seed-only; swapd's recipe seeds it, and
/// svctest's recipe seeds it too, to drive only the request gate's refusal,
/// which hands nothing out.
pub const VFSD_SWAP: &[u8] = b"vfsd.swap";

/// `SEND|GRANT` on memmgr's endpoint badged
/// `memmgr_labels::SWAP_AUTHORITY` alone: the swap service's interface to
/// memmgr's disk tier (`SWAP_REGISTER` to `SWAP_WANTED`, `SWAP_LOST`). Seed-only, its
/// seeds keeping `GRANT`, since the swap labels move caps to memmgr; swapd's
/// recipe seeds it, and svctest's recipe seeds it too, as a second swap
/// client that registers nothing.
pub const MEMMGR_SWAP: &[u8] = b"memmgr.swap";

/// `SEND|GRANT` on memmgr's endpoint badged
/// `memmgr_labels::HOLD_AUTHORITY` alone: the registration of the endpoint
/// memmgr redirects the faults it has no memory for to
/// (`memmgr_labels::HOLD_REGISTER`), whose receiver may keep any process's
/// faulting thread waiting. Seed-only, its seeds keeping `GRANT`, since the
/// registration moves two caps to memmgr; crashd's recipe alone seeds it.
pub const MEMMGR_HOLD: &[u8] = b"memmgr.hold";

/// `SEND|GRANT` on the master log endpoint badged
/// `log_labels::LOG_QUERY_AUTHORITY`: logd's `QUERY_SLOTS` and
/// `QUERY_HISTORY` surface, and `LOG_SUBSCRIBE` in the interactive
/// followers' pool (`services/logd/docs/ipc-interface.md` § Queries,
/// § Subscriptions). svcmgr mints it from its master-log source. Seed-only,
/// its seeds keeping `GRANT`, since a subscription moves its signal to logd;
/// seeded by svctest, whose logd phases read slots and history and follow
/// the journal through it, by the `pstore-writer` fixture, and by sessiond's
/// usertest-image recipe, though no profile takes it, so no session holds it:
/// a session's processes read the log through its `logd.read`
/// (`log_labels::READER_BADGE`).
pub const LOGD_QUERY: &[u8] = b"logd.query";

/// `SEND|GRANT` on the master log endpoint badged
/// `log_labels::LOG_FOLLOW_AUTHORITY`: the queries and `LOG_SUBSCRIBE` in the
/// external sinks' pool, which no interactive follower can fill
/// (`services/logd/docs/ipc-interface.md` § Subscriptions). svcmgr mints it
/// from its master-log source. Seed-only, its seeds keeping `GRANT`; seeded
/// by an external sink's recipe, and by svctest, whose `logd_follow` phase
/// fills its pool.
pub const LOGD_FOLLOW: &[u8] = b"logd.follow";

/// SEND on the master log endpoint badged
/// `log_labels::LOG_CONTROL_AUTHORITY`: logd's `SINK_LIST` and `SINK_SET`,
/// which read and change the sinks' settings
/// (`services/logd/docs/ipc-interface.md` § Sink control). svcmgr mints it
/// from its master-log source. Seed-only; seeded by svctest, whose
/// `logd_control` phase steers a sink through it, and by sessiond's
/// usertest-image recipe for the test profile's view service, which grants it
/// to the log tester's launch and to `log`'s.
pub const LOGD_CONTROL: &[u8] = b"logd.control";

/// SEND on the master log endpoint badged
/// `log_labels::LOG_FLUSH_AUTHORITY`: logd's `LOG_FLUSH` barrier. svcmgr
/// mints it from its master-log source. Seed-only; seeded by pwrmgr, which
/// waits on it before it powers the system off or resets it, by acpid,
/// before its sleep or reset register write, by crashd, before it declines
/// a fault, and by svctest, whose `logd_flush` phase checks it
/// (`services/logd/docs/ipc-interface.md` § Flush barrier).
pub const LOGD_FLUSH: &[u8] = b"logd.flush";

/// `SEND|GRANT` on sessiond's service endpoint with a client badge carrying
/// `sessiond_labels::OPERATOR_AUTHORITY` and `REMOTE_AUTHORITY`: the interface
/// labels, through which an interface opens operator sessions as one image
/// policy knows as `remote` (services/sessiond/docs/ipc-interface.md).
/// Seed-only, its seeds keeping `GRANT`; seeded by svctest alone, whose
/// sessiond phases open sessions through it.
pub const SESSIOND_OPERATOR: &[u8] = b"sessiond.operator";

/// `SEND|GRANT` on sessiond's service endpoint with a client badge carrying
/// `sessiond_labels::OPERATOR_AUTHORITY` and `CONSOLE_AUTHORITY`: the
/// interface labels as the local console, whose opens may take the slots
/// sessiond reserves for local-console logins
/// (services/sessiond/docs/ipc-interface.md). Seed-only, its seeds keeping
/// `GRANT`; seeded by the terminal.
pub const SESSIOND_CONSOLE: &[u8] = b"sessiond.console";

/// SEND on sessiond's shutdown endpoint with a client badge carrying
/// `sessiond_labels::SHUTDOWN_AUTHORITY`: `END_SESSIONS`, which ends every
/// session before a power-off or reset, and `RESUME_SESSIONS`, which admits
/// opens again when the act did not take effect
/// (services/sessiond/docs/ipc-interface.md). Seed-only; seeded by pwrmgr.
pub const SESSIOND_SHUTDOWN: &[u8] = b"sessiond.shutdown";

/// SEND on sessiond's service endpoint with a client badge carrying no
/// right, so sessiond's gate refuses every operator label: the public
/// negative-test twin of [`SESSIOND_OPERATOR`], published only by sessiond's
/// test recipe. svctest resolves it through `QUERY_ENDPOINT`; ubench's recipe
/// seeds it, and ubench waits on it for sessiond's start.
pub const SESSIOND_DENY: &[u8] = b"sessiond.deny";

/// SEND|GRANT on crashd's live-core endpoint with a client badge carrying
/// `crashd_labels::LIVE_CORE_AUTHORITY`: the authority to ask crashd for an
/// ELF core of a live process (services/crashd/docs/operation.md § Live
/// Core), whose request moves the account the snapshot is charged to.
/// Seed-only; seeded only by svctest's recipe, for its `crashd_live_core` phase.
pub const CRASHD_CORE: &[u8] = b"crashd.core";

/// SEND on crashd's live-core endpoint whose client badge carries no right:
/// the negative-test twin of [`CRASHD_CORE`], which crashd's test recipe
/// publishes in an svctest image and svctest resolves through
/// `QUERY_ENDPOINT`.
pub const CRASHD_DENY: &[u8] = b"crashd.deny";

/// SEND on vfsd's service endpoint badged
/// `vfsd_labels::SESSION_MINTER_BADGE`, of vfsd's session-minter kind: the
/// capability from which per-session namespace endpoints are to be minted
/// (docs/capability-model.md § Kind and rights pattern). vfsd serves the
/// session-minter labels on it (`vfsd_labels::TABLE`). init mints it and
/// endows svcmgr with it. Seed-only, its seeds keeping `GRANT`, since
/// `OPEN_SESSION` and `WATCH_OWNERS` move caps to vfsd; seeded by sessiond's
/// recipes only (svctest seeds `VFSD_SESSIONS_TEST` in its place).
pub const VFSD_SESSIONS: &[u8] = b"vfsd.sessions";

/// SEND on vfsd's service endpoint badged `vfsd_labels::SESSION_MINTER_TEST_BADGE`:
/// a second session minter, identity 1, whose sessions vfsd keeps apart from
/// sessiond's, so a test can open, end and reset its own without touching
/// sessiond's. init mints it and endows svcmgr with it. Seed-only, its seeds
/// keeping `GRANT`, since `OPEN_SESSION` and `WATCH_OWNERS` move caps to vfsd,
/// and seeded only by a test recipe (svctest's), which a recipe seeding
/// it is judged to be (xtask/src/layers.rs).
pub const VFSD_SESSIONS_TEST: &[u8] = b"vfsd.sessions.test";

/// SEND on the master log endpoint badged
/// `log_labels::SESSION_MINTER_BADGE`, of logd's session-minter kind: the
/// capability through which per-session log endpoints are opened
/// (docs/capability-model.md § Kind and rights pattern). logd serves the
/// session-minter labels on it (`log_labels::TABLE`). svcmgr mints it
/// from its master-log source. Seed-only, its seeds keeping `GRANT`, since
/// `OPEN_SESSION` moves a cap to logd; seeded by sessiond's recipes only
/// (svctest seeds `LOGD_SESSIONS_TEST` in its place).
pub const LOGD_SESSIONS: &[u8] = b"logd.sessions";

/// SEND on the master log endpoint badged
/// `log_labels::SESSION_MINTER_TEST_BADGE`: a second log session minter,
/// identity 1, whose sessions logd keeps apart from sessiond's, so a test can
/// open, end and reset its own without touching sessiond's. svcmgr mints it
/// from its master-log source. Seed-only, its seeds keeping `GRANT`, since
/// `OPEN_SESSION` moves a cap to logd, and seeded only by a test recipe
/// (svctest's), which a recipe seeding it is judged to be
/// (xtask/src/layers.rs).
pub const LOGD_SESSIONS_TEST: &[u8] = b"logd.sessions.test";

/// SEND of the client kind on swapd's endpoint, which swapd's recipe provides
/// so that svcmgr holds the endpoint across swapd's restarts. swapd's request
/// gate admits nothing on it (`swapd_labels`). Published with `GRANT`, and so
/// seed-only: a test recipe (svctest's) seeds it to send the gate capabilities
/// it must delete, and no process can queue calls on swapd through
/// `QUERY_ENDPOINT`.
pub const SWAPD_RESTORE: &[u8] = b"swapd.restore";
