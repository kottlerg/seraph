// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/viewd_labels.rs

//! IPC labels for the view service (`viewd`), the per-session namespace
//! server (`services/viewd/README.md`).
//!
//! The view service serves five endpoints, apart: the namespace endpoint, on
//! which every node cap of the session's view outside its in-memory and app
//! trees is minted, the request endpoint, on which sessiond initialises the
//! view ([`INIT`]) and a launcher resolves a command name
//! ([`RESOLVE_COMMAND`]), the jobs endpoint, on which every launch view's job
//! badge is minted and served, the tmpfs endpoint, on which a tmpfs thread
//! serves the fs-driver protocol for the session's in-memory trees, and the
//! apps endpoint ([`APPS_NAME`]), on which a thread serves the view's app trees
//! read-only. Every request on the first three is checked against one
//! request-gate table, [`TABLE`] (`crate::gate`), before a handler sees it, and
//! an admitted request of an operation its endpoint does not serve is refused
//! there too ([`ViewOp::served_on`]). Its badges are in the kind and rights
//! layout (`crate::badge`): a node cap, which `namespace_protocol` mints with
//! its node and rights in the low 48 bits, is of kind 0 ([`NODE`]), and a
//! request-endpoint SEND of its holder's kind ([`SESSIOND`], [`RESOLVER`]). So
//! a namespace request sent on the request endpoint, and a request-endpoint
//! label sent on a node cap, is refused `crate::gate::Refusal::WrongKind`. The
//! labels carry no version: the gate refuses a request of another shape
//! (`shared/ipc/README.md` § Wire Stability).

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};
use crate::gate::{Admitted, BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};
use crate::procmgr_labels::{
    APP_DIGEST_WORDS, APP_TARGET_MAX_WORDS, AppTarget, CREATE_APP_ENTRY_MAX,
    CREATE_APP_IDENTIFIER_MAX, CREATE_APP_PATH_MAX,
};
use crate::{IpcMessage, MSG_DATA_WORDS_MAX, ns_labels, viewd_errors};

/// The kind of a node cap on the namespace endpoint: kind 0, which every
/// badge `namespace_protocol::pack` makes carries, its node and rights in
/// the identity's bits.
pub const NODE: Kind = Kind::CLIENT;
/// The kind of sessiond's SEND on the request endpoint, which [`INIT`]
/// needs.
pub const SESSIOND: Kind = Kind::new::<1>();
/// The kind of a launcher's SEND on the request endpoint, which
/// [`RESOLVE_COMMAND`] needs.
pub const RESOLVER: Kind = Kind::new::<2>();
/// The kind of a job badge, a SEND the view service mints for one job
/// ([`JOB_BADGE`]) on the request endpoint, or for a launch view on its jobs
/// endpoint, which [`LAUNCH_VIEW`] needs.
pub const JOB: Kind = Kind::new::<3>();
/// The kind of a volume placer, a SEND on the request endpoint the view
/// service mints for the leader ([`VOLUME_PLACER`]), which [`ADD_VOLUME`]
/// needs.
pub const VOLUME: Kind = Kind::new::<4>();

/// [`RESOLVER`] right: start jobs ([`JOB_BADGE`]). The leader's SEND
/// carries it ([`LEADER_RESOLVER_BADGE`]).
pub const RESOLVER_RIGHT_JOBS: Rights = Rights::bit::<0>();
/// [`JOB`] right: launch a child into the job ([`LAUNCH_VIEW`]).
pub const JOB_RIGHT_LAUNCH: Rights = Rights::bit::<0>();
/// [`JOB`] right: launch an entry whose `callers` is `leader`. The badge a
/// [`JOB_BADGE`] reply hands the leader carries it; the copy a launch view
/// is granted does not.
pub const JOB_RIGHT_LEADER: Rights = Rights::bit::<1>();
/// [`VOLUME`] right: place a root under the session's `/volumes`
/// ([`ADD_VOLUME`]), the one right a placer carries.
pub const VOLUME_RIGHT_ADD: Rights = Rights::bit::<0>();

/// The badge sessiond mints its SEND on a session's request endpoint with:
/// [`SESSIOND`], no rights, identity 0.
pub const SESSIOND_BADGE: u64 = Badge::with_identity_bits(SESSIOND, Rights::NONE, 0).raw();
/// The badge of a SEND of kind [`RESOLVER`] with no right, identity 0: it
/// resolves names and starts no job.
pub const RESOLVER_BADGE: u64 = Badge::with_identity_bits(RESOLVER, Rights::NONE, 0).raw();
/// The badge sessiond mints its resolver on a session's request endpoint
/// with, whose copy the leader's granted table carries as [`RESOLVER_NAME`]:
/// [`RESOLVER`], [`RESOLVER_RIGHT_JOBS`], identity 0.
pub const LEADER_RESOLVER_BADGE: u64 =
    Badge::with_identity_bits(RESOLVER, RESOLVER_RIGHT_JOBS, 0).raw();
/// The badge of every volume placer a [`VOLUME_PLACER`] reply hands out:
/// [`VOLUME`], [`VOLUME_RIGHT_ADD`] alone, identity 0.
pub const VOLUME_PLACER_BADGE: u64 = Badge::with_identity_bits(VOLUME, VOLUME_RIGHT_ADD, 0).raw();

/// The name under which the view service's creator, sessiond, gives it the
/// RECV of its request endpoint in its named bootstrap round.
pub const REQUEST_NAME: &str = "viewd.request";
/// The name under which sessiond gives the view service its namespace
/// endpoint, on which it receives and from which it mints every node cap.
pub const NAMESPACE_NAME: &str = "viewd.namespace";
/// The name under which sessiond gives the view service its tmpfs endpoint,
/// on which it receives the fs-driver protocol's requests for its in-memory
/// trees and from which it mints their node, open and session caps.
pub const TMPFS_NAME: &str = "viewd.tmpfs";
/// The name under which sessiond gives the view service its apps endpoint,
/// on which it receives the fs-driver protocol's requests for the view's app
/// trees (`/apps/<identifier>`) and from which it mints their node, open
/// and session caps.
pub const APPS_NAME: &str = "viewd.apps";
/// The name under which sessiond gives the view service its SEND on devmgr's
/// registry that carries `devmgr_labels::PHASE_QUERY` alone, on which it asks
/// whether a system sleep holds the disks when a server of files does not answer.
pub const PHASE_NAME: &str = "viewd.phase";
/// The name under which a session's leader finds, in its granted table, which
/// sessiond's install of its view fills, a SEND of the [`RESOLVER`] kind on
/// its view service's request endpoint.
pub const RESOLVER_NAME: &str = "viewd.resolver";

/// The name under which a launch view's process finds its job badge in its
/// granted table: a SEND of kind [`JOB`] carrying [`JOB_RIGHT_LAUNCH`],
/// whose identity names its job and its launch view, installed by the
/// view service's [`LAUNCH_VIEW`].
pub const JOB_NAME: &str = "viewd.job";

/// Initialise the view, once, from sessiond's SEND ([`SESSIOND`]).
///
/// Request: `data[0]` the view's flags ([`VIEW_FLAGS`]); `data[1]` the
/// count of the profile's sets, at most [`SETS_MAX`]; then one name
/// block (`crate::with_name_block`) per set, in the profile's order, each a
/// set's install path of 1 to [`SET_PATH_MAX`] bytes; with [`VIEW_GRANTS`] or
/// [`VIEW_MACHINE_GRANTS`], the profile's name block of 1 to
/// [`PROFILE_NAME_MAX`] bytes ([`Grants`]), then with [`VIEW_GRANTS`] the
/// [`GRANTS_DIGEST_WORDS`] words of its image grants' digest, and with
/// [`VIEW_MACHINE_GRANTS`] those of the grants ceiling's; and nothing after
/// them. cap[0] and cap[1]: charge-only handles to the session-scratch node and to the jobs node, which the view's in-memory
/// trees are charged through ([`InitRequest::charges`]). Then, when the session holds owner storage,
/// its owner root, never beside [`VIEW_OWNER_IN_MEMORY`]; and with
/// [`VIEW_MACHINE_SET`], last, a verified-index handle on the machine's
/// provisioning statement (`procmgr_labels::VERIFIED_INDEX`), through
/// which the view reads the machine set and, with [`VIEW_MACHINE_GRANTS`],
/// the statement's grants of the profile. Reply `SUCCESS` with the leader's
/// root, the view's root node at every right, in cap[0], and the counts
/// [`InitAnswer`] reads in its data words.
/// `INVALID_ARGUMENT` for a request [`decode_init`] refuses or a set path
/// that is not a set's install path, `ALREADY_INIT` for a second `INIT`,
/// `SET_REFUSED` when a set cannot be read or does not verify,
/// `OUT_OF_MEMORY`, and `IO_ERROR` when memmgr does not state the jobs
/// node's max. Specified in `services/viewd/docs/ipc-interface.md`
/// § `INIT`.
pub const INIT: u64 = 1;
/// Resolve a command name of `/commands` to the app that exports it, from
/// the leader's SEND ([`RESOLVER`]), in the session view, or from a job
/// badge ([`JOB`] carrying [`JOB_RIGHT_LAUNCH`]), in the view it names.
///
/// Request: `data[0]` the name's length, 1 to [`COMMAND_NAME_MAX`] bytes,
/// then its bytes, and nothing after them. Reply `SUCCESS` with the app's
/// directory read-only in cap[0], and for an interpreted entry its
/// interpreter's in cap[1]: on [`RESOLVER`] its directory in its store, on
/// a job badge its tree on the apps endpoint ([`APPS_NAME`]); its data words
/// are the [`ResolveAnswer`]: the flags, then the app block
/// `CREATE_FROM_APP` takes (`procmgr_labels::AppTarget`).
/// `INVALID_ARGUMENT` for a request [`decode_resolve`] refuses, `NOT_INIT`
/// before [`INIT`], `STALE_JOB` for a job badge whose job or view has
/// ended, `NOT_FOUND` for a name `/commands` does not hold or a view
/// without `/commands`, `SEAL_MISMATCH` when the app's seal is not the one
/// its set names, `IO_ERROR` when the store cannot be read. Specified in
/// `services/viewd/docs/ipc-interface.md` § `RESOLVE_COMMAND`.
pub const RESOLVE_COMMAND: u64 = 2;
/// Resolve an entry of an app by the app's identifier and the entry's name
/// or its executable's seal path, from the leader's SEND ([`RESOLVER`]), in
/// the session view (how sessiond finds the row of an app leader), or from a
/// job badge ([`JOB`] carrying [`JOB_RIGHT_LAUNCH`]), in the view it names.
///
/// Request: a name block (`crate::with_name_block`) holding the identifier,
/// 1 to `procmgr_labels::CREATE_APP_IDENTIFIER_MAX` bytes, its length word
/// carrying [`RESOLVE_BY_EXEC`] or not, then one holding the entry's name,
/// 1 to `procmgr_labels::CREATE_APP_ENTRY_MAX` bytes, or with
/// [`RESOLVE_BY_EXEC`] the executable's path, 1 to [`RESOLVE_EXEC_MAX`]
/// bytes, and nothing after them. Reply as [`RESOLVE_COMMAND`]'s, a hidden
/// entry answered as any other: the answer grants no create, which procmgr
/// decides on the creator. `INVALID_ARGUMENT` for a request
/// [`decode_resolve_app`] refuses, `NOT_INIT` before [`INIT`], `STALE_JOB`
/// as for [`RESOLVE_COMMAND`], `NOT_FOUND` for an identifier the view's
/// `/apps` does not list or an entry its seal does not hold (by
/// [`RESOLVE_BY_EXEC`], no entry runs the path), `EXEC_AMBIGUOUS` for a
/// path two or more entries run, `SEAL_MISMATCH` and `IO_ERROR` as for
/// [`RESOLVE_COMMAND`]. Specified in `services/viewd/docs/ipc-interface.md`
/// § `RESOLVE_APP`.
pub const RESOLVE_APP: u64 = 3;
/// Start a job: mint its job badge, from the leader's SEND ([`RESOLVER`]
/// carrying [`RESOLVER_RIGHT_JOBS`]).
///
/// Request: the job's ceiling, as session paths ([`Paths`]): `data[0]` the
/// count of paths, at most [`PATHS_MAX`], then one name block
/// (`crate::with_name_block`) per path of 1 to [`SESSION_PATH_MAX`] bytes,
/// and nothing after them; cap[0] a charge-only handle of the memory node the
/// job's `/scratch` is charged to, which the view service holds until the
/// job ends and deletes on a refusal. Reply `SUCCESS` with the job badge in
/// cap[0]: a SEND of kind [`JOB`] carrying [`JOB_RIGHT_LAUNCH`] and
/// [`JOB_RIGHT_LEADER`], whose identity names the job and the leader's
/// view. `INVALID_ARGUMENT` for a request [`decode_paths`] refuses, a
/// path that names no entry a launch grants, or a handle memmgr refuses,
/// `NOT_INIT` before [`INIT`], `NOT_IN_VIEW` for a path the leader's view
/// does not hold, `LIMIT` past the jobs or the job trees the view service
/// holds, when the places its ended jobs left taken leave no whole share
/// (`PROCESSES_PER_JOB`, docs/limits.md) for one more job, or once the session
/// has spent its job serials,
/// `IO_ERROR` when the call for the `/scratch` root's page fails, and
/// `OUT_OF_MEMORY` when the node gives no page or a cap cannot be made.
/// Specified in `services/viewd/docs/ipc-interface.md` § `JOB_BADGE`.
pub const JOB_BADGE: u64 = 4;
/// Compose and install the launch view of a child that `CREATE_FROM_APP`
/// made and that has not started, from a job badge ([`JOB`] carrying
/// [`JOB_RIGHT_LAUNCH`]).
///
/// Request: the session paths of the entries the launch grants, the
/// `/apps/<identifier>` trees it passes and the child's own storage it names
/// ([`LaunchRequest`]): `data[0]` the count of paths, at most [`PATHS_MAX`],
/// with [`LAUNCH_CWD`] set when a working directory follows them and
/// [`LAUNCH_ASKS`] when the launch grants the entry's own path asks too, then
/// the paths laid out as [`JOB_BADGE`]'s, then, with [`LAUNCH_CWD`], the
/// working directory's session path as one name block of 1 to [`CWD_PATH_MAX`]
/// bytes, and nothing after; cap[0] the child's launcher handle with the Send
/// right, carrying `procmgr_labels::LAUNCHER_RIGHT_QUERY`,
/// `procmgr_labels::LAUNCHER_RIGHT_OBSERVE` and
/// `procmgr_labels::LAUNCHER_RIGHT_NARROW`, which the view service deletes on
/// every path. Reply `SUCCESS` with no word and no cap: the child's view is
/// installed, and it may start. `INVALID_ARGUMENT` as for [`JOB_BADGE`],
/// `NOT_INIT` before [`INIT`], `NOT_ADOPTED` before [`ADOPT_LEADER`],
/// `STALE_JOB` for a badge whose job or view has ended, `JOB_LAUNCHED` on the
/// leader's job badge once its job's first process was launched, `NOT_DECLARED`
/// for a path of an app's own storage that is not the child's own or that its
/// entry does not declare, `CWD_REFUSED` for a working directory under `/self`,
/// or under `/scratch` on the leader's job badge, `CWD_ABSENT` for one the
/// child's view does not hold, `CWD_BUSY` for one outside the tmpfs trees whose
/// walk the view service does not admit while other walks wait on servers, its
/// bound on the launches' walks checked once the request decodes and its badge
/// resolves, before any refusal or referral that needs procmgr or the
/// composition, which may be sent again for [`BUSY_WAIT_MS`], `CWD_HELD` for
/// the same while a sleep holds the disks those walks wait for, `NOT_ADMITTED`
/// for a cap that is no launcher handle of procmgr's, one revoked or without
/// Send or a right above, or one procmgr does not confirm as an unstarted child
/// of the leader's tree whose view no install holds, an agent's
/// (`procmgr_labels::IDENTITY_AGENT`), which runs only under its creator's view
/// ([`INHERIT_VIEW`]), or an identity no set row of the session maps,
/// `LEADER_ONLY` for an entry whose `callers` is `leader` on a badge without
/// [`JOB_RIGHT_LEADER`], `MANIFEST_REFUSED` for a seal whose hash is not the
/// set row's or a manifest that does not decode or disagrees with the seal,
/// `NOT_IN_VIEW` and `NOT_ASKED` for a path the caller's view does not hold or
/// no ask of the entry covers but one the rules withhold, `PENDING` with the
/// ticket in `data[0]` ([`pending_reply`]) when every path passes those checks
/// and some lie beyond the job's ceiling or are covered only by an ask the
/// rules leave to consent: the launch is referred to the leader
/// ([`REFERRALS`]), the view is not installed, and [`TICKET`] reads the
/// referral's end; `REFERRALS_FULL` for such a launch while its job holds the
/// most tickets, `LIMIT` when the job holds its `PROCESSES_PER_JOB` places
/// (docs/limits.md), one for each of its processes and each observer whose end
/// the view service has not received, which only that job's ends free, when no
/// view serial is left for it, or when the launched app's groups do not fit
/// those the session holds, `INSTALL_REFUSED` when procmgr refuses the
/// install or the observer, `IO_ERROR` and `OUT_OF_MEMORY`. Specified in
/// `services/viewd/docs/ipc-interface.md` § `LAUNCH_VIEW`.
pub const LAUNCH_VIEW: u64 = 5;
/// Hand the view service the view installer over the session's leader,
/// once, from sessiond's SEND ([`SESSIOND`]): the authority every
/// [`LAUNCH_VIEW`] installs with, the session's instance, and the leader's
/// app.
///
/// Request: one name block (`crate::with_name_block`) holding the session's
/// instance, its profile's name, of 1 to [`INSTANCE_MAX`] bytes, and
/// nothing after it ([`decode_adopt`]); cap[0] the installer
/// (`procmgr_labels::VIEW_INSTALLER`) sessiond minted over the leader,
/// and cap[1] a launcher handle over the leader
/// carrying `procmgr_labels::LAUNCHER_RIGHT_QUERY` alone, on which the view
/// service asks procmgr for the leader's app (`QUERY_IDENTITY`). Reply
/// `SUCCESS` with no word and no cap. `INVALID_ARGUMENT` for a request
/// [`decode_adopt`] refuses or an instance that is not of the entry-name
/// form, `NOT_INIT` before [`INIT`], `ALREADY_ADOPTED` for a second,
/// `NOT_ADMITTED` for an installer or a handle that is not on procmgr's
/// endpoint, for a handle procmgr does not answer on or for a leader
/// it records an app of that no set row of the session maps, `LIMIT` for
/// an app whose groups do not fit the session's table, and
/// `MANIFEST_REFUSED` and `IO_ERROR` as for [`LAUNCH_VIEW`]'s manifest.
/// The view service answers within [`ADOPT_DEADLINE_MS`], keeps the
/// installer on `SUCCESS` and deletes every other cap on every path.
/// Specified in
/// `services/viewd/docs/ipc-interface.md` § `ADOPT_LEADER`.
pub const ADOPT_LEADER: u64 = 6;
/// Read and answer the launches referred to the leader, from the leader's
/// SEND ([`RESOLVER`] carrying [`RESOLVER_RIGHT_JOBS`]).
///
/// Request ([`ReferralsRequest`]): `data[0]` the verb, `data[1]` its
/// argument. [`REFERRAL_NEXT`], `data[1]` a ticket and no cap: reply
/// `SUCCESS` with the [`ReferralAnswer`] of the first pending ticket after
/// it, in ticket order, or `NOT_FOUND` when none is pending after it.
/// [`REFERRAL_REFUSE`], `data[1]` a ticket and no cap: the referral ends
/// refused and its launcher's signal is signalled; reply `SUCCESS`, or
/// `NOT_FOUND` for a ticket that is not pending. [`REFERRAL_WATCH`],
/// `data[1]` zero and cap[0] the leader's signal, a capability with the
/// notify right alone to a Notification of the leader's: the view service keeps it
/// for the session's life, in place of an earlier one, and signals it, bit 0,
/// each time it queues a referral, and at once when one is pending; reply
/// `SUCCESS`. Before the verb is answered, every pending ticket past its
/// timeout ends timed out. `INVALID_ARGUMENT` for a request
/// [`decode_referrals`] refuses or a signal that is not a Notification with
/// the notify right alone, `NOT_INIT` before [`INIT`]. The view service deletes a
/// signal it does not keep. Specified in
/// `services/viewd/docs/ipc-interface.md` § `REFERRALS`.
pub const REFERRALS: u64 = 7;
/// Read the end of a referred launch, from a job badge ([`JOB`] carrying
/// [`JOB_RIGHT_LAUNCH`]) of the job and the view whose launch was referred.
///
/// Request ([`TicketRequest`]): `data[0]` the ticket a [`LAUNCH_VIEW`]
/// answered `PENDING` with; cap[0], when present, the launcher's signal, a
/// capability with the notify right alone to a Notification of the launcher's.
/// Reply `PENDING` while the ticket is pending, the signal kept in place of
/// an earlier one and signalled, bit 0, when the ticket ends;
/// `REFERRAL_REFUSED` or `REFERRAL_TIMED_OUT` once it ended, which releases
/// the ticket. `INVALID_ARGUMENT` for a signal that is not a Notification
/// with the notify right alone, `NOT_INIT` before [`INIT`], `STALE_JOB` for a
/// badge whose job or view has ended, `NOT_FOUND` for a ticket the badge's
/// job and view do not hold. The view service deletes the signal on every
/// path but a pending ticket's. Specified in
/// `services/viewd/docs/ipc-interface.md` § `TICKET`.
pub const TICKET: u64 = 8;
/// Mint a volume placer, from the leader's SEND ([`RESOLVER`] carrying
/// [`RESOLVER_RIGHT_JOBS`]): the one authority that places a root under
/// the session's `/volumes`, which the leader hands on to the program that
/// mounts a medium or unlocks a volume.
///
/// Request: no word and no cap. Reply `SUCCESS` with cap[0] a SEND on the
/// request endpoint badged [`VOLUME_PLACER_BADGE`], which carries
/// [`ADD_VOLUME`] alone: the request gate refuses every other label sent on
/// it. `NOT_INIT` before [`INIT`], `OUT_OF_MEMORY`. Specified in
/// `services/viewd/docs/ipc-interface.md` § `VOLUME_PLACER`.
pub const VOLUME_PLACER: u64 = 9;
/// Place a root under the session's `/volumes`, from a volume placer
/// ([`VOLUME`] carrying [`VOLUME_RIGHT_ADD`]).
///
/// Request: one name block (`crate::with_name_block`) holding the volume's
/// name, of 1 to [`VOLUME_NAME_MAX`] bytes, and nothing after it
/// ([`decode_add_volume`]); cap[0] the root, a node cap the server that
/// minted it derived the name for. Reply `SUCCESS` with no word and no cap:
/// the root is `/volumes/<name>` in the session view for the session's
/// life. `INVALID_ARGUMENT` for a request [`decode_add_volume`] refuses, a
/// name not of the entry-name form (so empty, `.`, `..` and a name holding
/// a separator), or a root that is not an endpoint capability with the Send
/// and Grant rights; `ALREADY_PLACED` for a name the session holds; `LIMIT` past
/// [`VOLUMES_MAX`]; `NOT_INIT` before [`INIT`]. The view service keeps
/// the root on `SUCCESS` and deletes it on every other path. Specified in
/// `services/viewd/docs/ipc-interface.md` § `ADD_VOLUME`.
pub const ADD_VOLUME: u64 = 10;
/// Install a launch view on a same-app child of the caller: a child
/// `CREATE_FROM_APP` made of a program of the caller's own app
/// (`procmgr_labels::CREATE_APP_OWN_PROGRAM`), or an agent
/// `procmgr_labels::CREATE_UNSEALED` made, not yet started, which runs
/// under the view the job badge names ([`JOB`] carrying
/// [`JOB_RIGHT_LAUNCH`]).
///
/// Request: `data[0]` zero, or [`LAUNCH_CWD`] alone when a working
/// directory follows, then, with [`LAUNCH_CWD`], the working directory's
/// session path as one name block of 1 to [`CWD_PATH_MAX`] bytes, and
/// nothing after ([`decode_inherit`]); cap[0] the child's launcher handle,
/// as for [`LAUNCH_VIEW`], which the view service deletes on every path.
/// Reply `SUCCESS` with no word and no cap: the badge's view is installed
/// on the child, with a job badge naming it and a copy of each of the floor's
/// named capabilities the view holds (`process_abi::FLOOR_NAMES`), and the
/// child may start.
/// `INVALID_ARGUMENT` for a request [`decode_inherit`] refuses,
/// `NOT_INIT` before [`INIT`], `NOT_ADOPTED` before [`ADOPT_LEADER`],
/// `NOT_INHERITABLE` on the leader's job badge, which names the session
/// view, and for a child procmgr does not record as a program of the
/// badge's view's own app or an agent of a process of it, `STALE_JOB` for a badge whose job or view has
/// ended, `NOT_ADMITTED` for a launcher handle procmgr does not confirm as
/// for [`LAUNCH_VIEW`], `CWD_REFUSED` for a working directory under `/self`
/// and `CWD_ABSENT`, `CWD_BUSY` and `CWD_HELD` as for [`LAUNCH_VIEW`], `LIMIT` when
/// the job holds its `PROCESSES_PER_JOB` places, as for [`LAUNCH_VIEW`],
/// `INSTALL_REFUSED`,
/// `IO_ERROR` and `OUT_OF_MEMORY`.
/// Specified in `services/viewd/docs/ipc-interface.md` § `INHERIT_VIEW`.
pub const INHERIT_VIEW: u64 = 11;
/// Hand the view named capabilities, before [`INIT`], from sessiond's SEND
/// ([`SESSIOND`]): a launch grants each to a child whose entry asks for it
/// under an ask the launch's rules grant, and every install, a launch's or an
/// inherit's, carries each of the floor's (`process_abi::FLOOR_NAMES`)
/// (`services/viewd/docs/launch.md` § Named capabilities).
///
/// Request: 1 to `MSG_CAP_SLOTS_MAX` caps, each named, in order, by the
/// request's words, as `crate::bootstrap::pack_named` packs a named round
/// ([`decode_named_caps`]). Reply `SUCCESS` with no word and no cap: the
/// view holds each cap under its name for the session's life. It may be sent
/// more than once before `INIT`. `INVALID_ARGUMENT` for a request
/// [`decode_named_caps`] refuses, a name neither of a named capability's
/// form (`app_manifest::is_capability`) nor one of the floor's
/// (`process_abi::FLOOR_NAMES`), or a name an earlier `NAMED_CAPS`
/// carried; `LIMIT` past `process_abi::GRANTED_MAX` names in all, a child's
/// granted table's entries; `ALREADY_INIT` after [`INIT`]; and
/// `OUT_OF_MEMORY`. A refused request adds none of its names. The view
/// service keeps the caps on `SUCCESS` and deletes them on every other path.
/// Specified in `services/viewd/docs/ipc-interface.md` § `NAMED_CAPS`.
pub const NAMED_CAPS: u64 = 12;
/// Hand the view the session's spaces, before [`INIT`], from sessiond's
/// SEND ([`SESSIOND`]): the view serves each at `/spaces/<name>`
/// (`services/viewd/docs/view.md` § Spaces).
///
/// Request: 1 to `MSG_CAP_SLOTS_MAX` roots, each named, in order, by its
/// space's name in the request's words, as for [`NAMED_CAPS`]
/// ([`decode_spaces`]). Reply `SUCCESS` with no word and no cap: the view
/// holds each root under its name for the session's life. It may be sent
/// more than once before `INIT`. `INVALID_ARGUMENT` for a request
/// [`decode_spaces`] refuses, a name not of the entry-name form
/// (`objsig::app::ident::is_entry_name`), a root that is not an endpoint cap
/// with Send and Grant, or a name an earlier `SPACES` carried; `LIMIT` past
/// [`SPACES_MAX`] spaces in all; `ALREADY_INIT` after [`INIT`]; and
/// `OUT_OF_MEMORY`. A refused request adds none of its spaces. The view
/// service keeps the roots on `SUCCESS` and deletes them on every other
/// path. Specified in `services/viewd/docs/ipc-interface.md` § `SPACES`.
pub const SPACES: u64 = 13;

/// [`REFERRALS`] verb: read the first pending referral after a ticket.
pub const REFERRAL_NEXT: u64 = 0;
/// [`REFERRALS`] verb: refuse a pending referral.
pub const REFERRAL_REFUSE: u64 = 1;
/// [`REFERRALS`] verb: keep the leader's signal.
pub const REFERRAL_WATCH: u64 = 2;

/// [`ReferralAnswer`] entry bit: `/apps`.
pub const REFERRED_APPS: u64 = 1 << 0;
/// [`ReferralAnswer`] entry bit: `/commands`.
pub const REFERRED_COMMANDS: u64 = 1 << 1;
/// [`ReferralAnswer`] entry bit: `/files`.
pub const REFERRED_FILES: u64 = 1 << 2;
/// [`ReferralAnswer`] entry bit: `/settings/common`.
pub const REFERRED_SETTINGS_COMMON: u64 = 1 << 3;
/// [`ReferralAnswer`] entry bit: `/temp`.
pub const REFERRED_TEMP: u64 = 1 << 6;
/// [`ReferralAnswer`] entry bit: `/runtime`.
pub const REFERRED_RUNTIME: u64 = 1 << 7;
/// [`ReferralAnswer`] bit: `/`, the whole namespace.
pub const REFERRED_WHOLE: u64 = 1 << 8;
/// The [`ReferralAnswer`] bit of `/volumes/<name>` at index `i` of the
/// session's volumes, in the order they were placed, is this many bits
/// above bit `i`.
pub const REFERRED_VOLUMES_SHIFT: u32 = 32;
/// Every [`ReferralAnswer`] volume bit.
pub const REFERRED_VOLUMES: u64 = ((1 << VOLUMES_MAX) - 1) << REFERRED_VOLUMES_SHIFT;
/// The [`ReferralAnswer`] bit of `/spaces/<name>` at index `i` of the
/// session's spaces, in the order [`SPACES`] named them, is this many bits
/// above bit `i`.
pub const REFERRED_SPACES_SHIFT: u32 = 16;
/// Every [`ReferralAnswer`] space bit.
pub const REFERRED_SPACES: u64 = ((1 << SPACES_MAX) - 1) << REFERRED_SPACES_SHIFT;
/// Every [`ReferralAnswer`] bit.
pub const REFERRED_ALL: u64 = REFERRED_APPS
    | REFERRED_COMMANDS
    | REFERRED_FILES
    | REFERRED_SETTINGS_COMMON
    | REFERRED_TEMP
    | REFERRED_RUNTIME
    | REFERRED_WHOLE
    | REFERRED_SPACES
    | REFERRED_VOLUMES;

/// The most volumes a session holds: an [`ADD_VOLUME`] past it is refused
/// `LIMIT` (`docs/limits.md`).
pub const VOLUMES_MAX: usize = 16;
/// The longest volume name an [`ADD_VOLUME`] names: an entry name's, the
/// form of the `volume:<name>` ask.
pub const VOLUME_NAME_MAX: usize = CREATE_APP_ENTRY_MAX;

/// The most spaces a session's view holds ([`SPACES`]), each a root of
/// vfsd's session endpoint, an anchor of the session's, beside the owner
/// root, within vfsd's 16 anchors per session.
pub const SPACES_MAX: usize = 8;

/// The most tickets one job holds, pending or ended and unread: a
/// [`LAUNCH_VIEW`] that would be referred past it is refused
/// `REFERRALS_FULL` (`docs/limits.md`).
pub const REFERRALS_PER_JOB: usize = 4;
/// Milliseconds a referral stays pending before it ends timed out: a
/// launcher waits on its signal ([`TICKET`]) at most this long after
/// `PENDING`, then reads the end (`docs/limits.md`).
pub const REFERRAL_TIMEOUT_MS: u64 = 5000;

/// Milliseconds from its first attempt that a client sends again what the
/// view service did not admit while other calls wait on servers, pausing
/// [`busy_pause`] between attempts: a [`LAUNCH_VIEW`] or an
/// [`INHERIT_VIEW`] refused `CWD_BUSY`, and a walk of a launch view answered
/// `Busy` (`shared/namespace-protocol/README.md` § Errors). Refused `CWD_HELD` or
/// answered `Held`, the client counts it again from that answer, however often:
/// a sleep's device phase, not a server, then holds the places. Twice the view
/// service's bound on one call it makes to a server, a walk ending at the
/// first call its server does not answer, so that a call a stalled server
/// holds frees its place within it (`docs/limits.md`). A freed place goes to
/// whichever request asks first, so the bound is not a promise of admission.
pub const BUSY_WAIT_MS: u64 = 20_000;
/// The pause before a request not admitted is sent the first time again: a walk
/// the view service serves from its own trees ends in milliseconds.
pub const BUSY_PAUSE_FIRST_MS: u64 = 2;
/// The longest pause between two attempts of a request not admitted: each pause
/// doubles the one before up to this, so a request waiting out a stalled server
/// asks about 16 times a second.
pub const BUSY_PAUSE_MAX_MS: u64 = 64;

/// The pause before a request not admitted is sent again, after a pause of
/// `last_ms` (0 before the first) and `waited_ms` since its first attempt, for
/// a caller with `deadline_ms` left to its own deadline, `None` for one with
/// none: [`BUSY_PAUSE_FIRST_MS`], then twice the pause before up to
/// [`BUSY_PAUSE_MAX_MS`], cut to what remains of [`BUSY_WAIT_MS`]. `None` once
/// the bound has passed, or when the deadline would pass before the pause ends:
/// the request is not sent again, and the refusal stands, rather than a resend
/// the deadline ends.
#[must_use]
pub fn busy_pause(last_ms: u64, waited_ms: u64, deadline_ms: Option<u64>) -> Option<u64>
{
    let next = if last_ms == 0
    {
        BUSY_PAUSE_FIRST_MS
    }
    else
    {
        last_ms.saturating_mul(2).min(BUSY_PAUSE_MAX_MS)
    };
    let left = BUSY_WAIT_MS.saturating_sub(waited_ms);
    let pause = next.min(left);
    (left > 0 && deadline_ms.is_none_or(|deadline| pause < deadline)).then_some(pause)
}

/// The bit the view service sends a launcher's signal ([`TICKET`]) when its
/// ticket ends, and the leader's ([`REFERRAL_WATCH`]) when a referral is
/// queued.
pub const REFERRAL_SIGNALLED: u64 = 1 << 0;

/// [`INIT`] flag: the session's owner storage is in memory, ending with the
/// session (a `persist = none` profile): the view serves `/files` and
/// `/settings` from a tree of its own, and the request carries no owner
/// root.
pub const VIEW_OWNER_IN_MEMORY: u64 = 1 << 2;
/// [`INIT`] flag: the request carries the machine set, a verified-index
/// handle on the machine's statement as its last cap
/// ([`InitRequest::machine`]); the view composes the statement's `apps.set`
/// after the profile's sets.
pub const VIEW_MACHINE_SET: u64 = 1 << 3;
/// [`INIT`] flag: the request names the profile's image grants
/// ([`Grants::image`]), the profile's name block after the sets' and the
/// SHA-512 of the grants file's body that sessiond accepted in the
/// [`GRANTS_DIGEST_WORDS`] words after it; the view reads
/// `/system/config/grants/<profile>.grants` and takes only that body.
pub const VIEW_GRANTS: u64 = 1 << 4;
/// [`INIT`] flag, only beside [`VIEW_MACHINE_SET`]: the request names the
/// statement's grants of the profile under image policy's grants ceiling
/// ([`Grants::ceiling`]), the profile's name block after the sets' and the
/// SHA-512 of the ceiling's body that sessiond accepted in the
/// [`GRANTS_DIGEST_WORDS`] words after the image grants' digest, if any;
/// the view reads the statement's `grants/<profile>.grants` through the
/// machine set's handle and `/system/config/sessiond/machine.grants`, and
/// takes the ceiling only at that body.
pub const VIEW_MACHINE_GRANTS: u64 = 1 << 5;
/// [`INIT`] flag: the session is a server's (a `preset = server` profile,
/// `docs/application-model.md` § Server preset): the session view holds no
/// more than its leader's entry is composed to at [`ADOPT_LEADER`], as a
/// launch with [`LAUNCH_ASKS`] from the whole session composes a child's,
/// with every ask the session's grants leave to consent withheld. Before
/// `ADOPT_LEADER` it holds only `/apps`, read-only and listing every app,
/// which sessiond walks to the leader's bundle.
pub const VIEW_SERVER: u64 = 1 << 6;
/// Every [`INIT`] flag; a request setting any other bit is refused.
pub const VIEW_FLAGS: u64 =
    VIEW_OWNER_IN_MEMORY | VIEW_MACHINE_SET | VIEW_GRANTS | VIEW_MACHINE_GRANTS | VIEW_SERVER;

/// The most sets one [`INIT`] names (`docs/limits.md`).
pub const SETS_MAX: usize = 4;
/// The longest install path of a set [`INIT`] names, in bytes.
pub const SET_PATH_MAX: usize = 64;
/// The longest profile name an [`INIT`] with [`VIEW_GRANTS`] or
/// [`VIEW_MACHINE_GRANTS`] carries, in
/// bytes: a profile's name is a label of sessiond's owners, which sessiond
/// asserts no longer.
pub const PROFILE_NAME_MAX: usize = 64;
/// The data words of each grants digest an [`INIT`] with [`VIEW_GRANTS`] or
/// [`VIEW_MACHINE_GRANTS`]
/// carries: a SHA-512, its bytes in order, as an app digest's
/// (`procmgr_labels::APP_DIGEST_WORDS`).
pub const GRANTS_DIGEST_WORDS: usize = crate::procmgr_labels::APP_DIGEST_WORDS;
/// The longest command name [`RESOLVE_COMMAND`] takes: the longest name
/// `/commands` lists, a namespace name's (`namespace_protocol::MAX_NAME_LEN`,
/// which the view service asserts equal).
pub const COMMAND_NAME_MAX: usize = 255;

/// The longest session path [`JOB_BADGE`] and [`LAUNCH_VIEW`] name: the
/// longest a launch names, `/containers/` and an identifier of
/// [`CREATE_APP_IDENTIFIER_MAX`] bytes, longer than an app's `/apps/` and
/// `/settings/` paths.
pub const SESSION_PATH_MAX: usize = b"/containers/".len() + CREATE_APP_IDENTIFIER_MAX;
/// The most paths a [`JOB_BADGE`] or a [`LAUNCH_VIEW`] names: `/` and each
/// root entry a launch grants by its path, which the view service asserts
/// within it; the `/apps/<identifier>` trees and the own storage a launch
/// names share the bound.
pub const PATHS_MAX: usize = 9;
/// [`LAUNCH_VIEW`] and [`INHERIT_VIEW`] `data[0]` flag, above a
/// [`LAUNCH_VIEW`]'s count of paths: a working directory's name block
/// follows the paths.
pub const LAUNCH_CWD: u64 = 1 << 32;
/// The longest working directory a [`LAUNCH_VIEW`] names: the name block
/// that fills a message after `data[0]`.
pub const CWD_PATH_MAX: usize = 8 * (MSG_DATA_WORDS_MAX - 2);
/// The longest instance an [`ADOPT_LEADER`] names: a profile's name, of the
/// entry-name form.
pub const INSTANCE_MAX: usize = CREATE_APP_ENTRY_MAX;
/// The longest the view service takes to answer an [`ADOPT_LEADER`], in
/// milliseconds from the start of its answer (`docs/limits.md`): each call
/// it makes for an app leader (procmgr's record, the walk to the app's
/// store, the manifest's `READ_APP_FILE`, the seal's read) is bounded by
/// what remains of it, and a call it ends fails the request. sessiond's
/// wait for the answer lies above it.
pub const ADOPT_DEADLINE_MS: u32 = 50_000;

/// The most data words of an [`INIT`]: the flags, the count, each set's
/// name block at its longest, and the grants' profile name block at its longest and
/// both digests. It is a word short of a message's, [`MSG_DATA_WORDS_MAX`], so a
/// block a later change adds goes in a request of its own before `INIT`, as
/// [`NAMED_CAPS`] does, or takes its words from a smaller bound.
pub const INIT_MAX_WORDS: usize = 2
    + SETS_MAX * (1 + SET_PATH_MAX.div_ceil(8))
    + 1
    + PROFILE_NAME_MAX.div_ceil(8)
    + 2 * GRANTS_DIGEST_WORDS;
/// The most data words of a [`JOB_BADGE`] or a [`LAUNCH_VIEW`]: a whole
/// message's, which bounds the paths' blocks together ([`Paths::new`]).
pub const PATHS_MAX_WORDS: usize = MSG_DATA_WORDS_MAX;
/// The most data words of an [`ADOPT_LEADER`]: the instance's name block at
/// its longest.
pub const ADOPT_MAX_WORDS: usize = 1 + INSTANCE_MAX.div_ceil(8);
/// The most data words of an [`ADD_VOLUME`]: the name's block at its
/// longest.
pub const ADD_VOLUME_MAX_WORDS: usize = 1 + VOLUME_NAME_MAX.div_ceil(8);
/// The most data words of a [`RESOLVE_COMMAND`].
pub const RESOLVE_MAX_WORDS: usize = 1 + COMMAND_NAME_MAX.div_ceil(8);
/// The most data words of a [`RESOLVE_APP`]: a whole message's, which
/// bounds the identifier's block and an executable path's together
/// ([`resolve_exec_message`]).
pub const RESOLVE_APP_MAX_WORDS: usize = MSG_DATA_WORDS_MAX;
/// The data words of a [`RESOLVE_COMMAND`] reply at its longest: the flags
/// and the app block.
pub const RESOLVE_REPLY_MAX_WORDS: usize = 1 + APP_TARGET_MAX_WORDS;
/// The data words of a [`ReferralAnswer`] at its longest: the ticket, the
/// two masks, and the identifier's and the entry's name blocks.
pub const REFERRAL_REPLY_MAX_WORDS: usize =
    5 + CREATE_APP_IDENTIFIER_MAX.div_ceil(8) + CREATE_APP_ENTRY_MAX.div_ceil(8);

const _: () = core::assert!(
    INIT_MAX_WORDS <= MSG_DATA_WORDS_MAX
        && RESOLVE_MAX_WORDS <= MSG_DATA_WORDS_MAX
        && RESOLVE_APP_MAX_WORDS <= MSG_DATA_WORDS_MAX
        && RESOLVE_REPLY_MAX_WORDS <= MSG_DATA_WORDS_MAX
        && REFERRAL_REPLY_MAX_WORDS <= MSG_DATA_WORDS_MAX
        && PATHS_MAX_WORDS <= MSG_DATA_WORDS_MAX
        && ADOPT_MAX_WORDS <= MSG_DATA_WORDS_MAX
        && ADD_VOLUME_MAX_WORDS <= MSG_DATA_WORDS_MAX
        && VOLUMES_MAX + REFERRED_VOLUMES_SHIFT as usize <= 64
        && 9 <= REFERRED_SPACES_SHIFT
        && SPACES_MAX + REFERRED_SPACES_SHIFT as usize <= REFERRED_VOLUMES_SHIFT as usize
        && CWD_PATH_MAX >= SESSION_PATH_MAX
        && 2 + CREATE_APP_IDENTIFIER_MAX.div_ceil(8) + CREATE_APP_ENTRY_MAX.div_ceil(8)
            <= MSG_DATA_WORDS_MAX
);

/// [`ResolveAnswer`] flag: the entry is interpreted, and the reply's cap[1]
/// is its interpreter's directory.
pub const RESOLVED_INTERPRETED: u64 = 1 << 0;

/// [`RESOLVE_APP`] flag in `data[0]`, the identifier's length word: the
/// second block holds the seal path of an entry's executable, 1 to
/// [`RESOLVE_EXEC_MAX`] bytes, in place of the entry's name, and names the
/// one entry that runs it.
pub const RESOLVE_BY_EXEC: u64 = 1 << 32;
/// The longest executable path a [`RESOLVE_APP`] with [`RESOLVE_BY_EXEC`]
/// names: a seal path's (`objsig::app::ident::PATH_MAX`).
pub const RESOLVE_EXEC_MAX: usize = CREATE_APP_PATH_MAX;
/// [`LAUNCH_VIEW`] flag in `data[0]`: beside the paths it names, the launch
/// grants each of the launched entry's own path asks whose part of the
/// namespace the caller's view holds (`services/viewd/docs/launch.md`
/// § The grant).
pub const LAUNCH_ASKS: u64 = 1 << 33;

/// The endpoint an operation is served on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endpoint
{
    /// The namespace endpoint: the node caps of the view.
    Namespace,
    /// The request endpoint: sessiond's SEND, the resolvers and the leader's
    /// job badges.
    Request,
    /// The jobs endpoint: the launch views' job badges, which the view
    /// service mints on an endpoint of its own so that no job's request
    /// reaches the request endpoint's thread.
    Jobs,
}

/// The view service's operations, one per row of [`TABLE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewOp
{
    /// `ns_labels::NS_LOOKUP`.
    Lookup,
    /// `ns_labels::NS_STAT`.
    Stat,
    /// `ns_labels::NS_READDIR`.
    Readdir,
    /// `ns_labels::NS_FORWARD`.
    Forward,
    /// [`INIT`].
    Init,
    /// [`RESOLVE_COMMAND`].
    Resolve,
    /// [`RESOLVE_APP`].
    ResolveApp,
    /// [`JOB_BADGE`].
    JobBadge,
    /// [`LAUNCH_VIEW`].
    LaunchView,
    /// [`ADOPT_LEADER`].
    AdoptLeader,
    /// [`REFERRALS`].
    Referrals,
    /// [`TICKET`].
    Ticket,
    /// [`VOLUME_PLACER`].
    VolumePlacer,
    /// [`ADD_VOLUME`].
    AddVolume,
    /// [`INHERIT_VIEW`].
    InheritView,
    /// [`RESOLVE_COMMAND`] on a job badge, in the view it names.
    ResolveInJob,
    /// [`RESOLVE_APP`] on a job badge, in the view it names.
    ResolveAppInJob,
    /// [`NAMED_CAPS`].
    NamedCaps,
    /// [`SPACES`].
    Spaces,
}

impl ViewOp
{
    /// Whether the operation is served on `endpoint`: a request admitted on
    /// an endpoint that does not serve it is refused as of the wrong kind.
    /// A job badge's operations are served on the request endpoint, the
    /// leader's, and on the jobs endpoint, a launch view's.
    #[must_use]
    pub const fn served_on(self, endpoint: Endpoint) -> bool
    {
        match self
        {
            Self::Lookup | Self::Stat | Self::Readdir | Self::Forward =>
            {
                matches!(endpoint, Endpoint::Namespace)
            }
            Self::Init
            | Self::Resolve
            | Self::ResolveApp
            | Self::JobBadge
            | Self::AdoptLeader
            | Self::Referrals
            | Self::VolumePlacer
            | Self::AddVolume
            | Self::NamedCaps
            | Self::Spaces => matches!(endpoint, Endpoint::Request),
            Self::LaunchView
            | Self::Ticket
            | Self::InheritView
            | Self::ResolveInJob
            | Self::ResolveAppInJob => matches!(endpoint, Endpoint::Request | Endpoint::Jobs),
        }
    }
}

/// The label bits outside a walk's opcode: its path length, in bits 16 to
/// 31 (`ns_labels::NS_LOOKUP`).
const WALK_MASK: u64 = !(0xFFFF << 16);

/// The data words of a walk: its rights word and a path of at most
/// `namespace_protocol::MAX_LOOKUP_PATH_LEN` bytes, a whole message's.
const WALK_WORDS: Count = Count::between(1, MSG_DATA_WORDS_MAX as u8);

/// The row of a node-cap label.
const fn node(op: ViewOp, opcode: u64, mask: u64, words: Count) -> Row<ViewOp>
{
    Row {
        op,
        opcode,
        mask,
        kind: NODE,
        rights: Need::Nothing,
        words,
        caps: Count::exactly(0),
    }
}

/// The rows of [`TABLE`]. A node cap's rights are the namespace protocol's,
/// which `namespace_protocol` checks itself, so no row asks for a right.
/// [`RESOLVE_COMMAND`] and [`RESOLVE_APP`] have a row for each of two
/// kinds: the leader's resolver's, in the session view, and a job badge's,
/// in the view the badge names.
const ROWS: [Row<ViewOp>; 19] = [
    node(ViewOp::Lookup, ns_labels::NS_LOOKUP, WALK_MASK, WALK_WORDS),
    node(
        ViewOp::Stat,
        ns_labels::NS_STAT,
        WHOLE_LABEL,
        Count::exactly(0),
    ),
    node(
        ViewOp::Readdir,
        ns_labels::NS_READDIR,
        WHOLE_LABEL,
        Count::exactly(1),
    ),
    node(
        ViewOp::Forward,
        ns_labels::NS_FORWARD,
        WALK_MASK,
        WALK_WORDS,
    ),
    Row {
        op: ViewOp::Init,
        opcode: INIT,
        mask: WHOLE_LABEL,
        kind: SESSIOND,
        rights: Need::Nothing,
        words: Count::between(2, INIT_MAX_WORDS as u8),
        caps: Count::between(2, 4),
    },
    Row {
        op: ViewOp::Resolve,
        opcode: RESOLVE_COMMAND,
        mask: WHOLE_LABEL,
        kind: RESOLVER,
        rights: Need::Nothing,
        words: Count::between(2, RESOLVE_MAX_WORDS as u8),
        caps: Count::exactly(0),
    },
    Row {
        op: ViewOp::ResolveApp,
        opcode: RESOLVE_APP,
        mask: WHOLE_LABEL,
        kind: RESOLVER,
        rights: Need::Nothing,
        words: Count::between(4, RESOLVE_APP_MAX_WORDS as u8),
        caps: Count::exactly(0),
    },
    Row {
        op: ViewOp::JobBadge,
        opcode: JOB_BADGE,
        mask: WHOLE_LABEL,
        kind: RESOLVER,
        rights: Need::Every(RESOLVER_RIGHT_JOBS),
        words: Count::between(1, PATHS_MAX_WORDS as u8),
        caps: Count::exactly(1),
    },
    Row {
        op: ViewOp::LaunchView,
        opcode: LAUNCH_VIEW,
        mask: WHOLE_LABEL,
        kind: JOB,
        rights: Need::Every(JOB_RIGHT_LAUNCH),
        words: Count::between(1, PATHS_MAX_WORDS as u8),
        caps: Count::exactly(1),
    },
    Row {
        op: ViewOp::AdoptLeader,
        opcode: ADOPT_LEADER,
        mask: WHOLE_LABEL,
        kind: SESSIOND,
        rights: Need::Nothing,
        words: Count::between(2, ADOPT_MAX_WORDS as u8),
        caps: Count::exactly(2),
    },
    Row {
        op: ViewOp::Referrals,
        opcode: REFERRALS,
        mask: WHOLE_LABEL,
        kind: RESOLVER,
        rights: Need::Every(RESOLVER_RIGHT_JOBS),
        words: Count::exactly(2),
        caps: Count::between(0, 1),
    },
    Row {
        op: ViewOp::Ticket,
        opcode: TICKET,
        mask: WHOLE_LABEL,
        kind: JOB,
        rights: Need::Every(JOB_RIGHT_LAUNCH),
        words: Count::exactly(1),
        caps: Count::between(0, 1),
    },
    Row {
        op: ViewOp::VolumePlacer,
        opcode: VOLUME_PLACER,
        mask: WHOLE_LABEL,
        kind: RESOLVER,
        rights: Need::Every(RESOLVER_RIGHT_JOBS),
        words: Count::exactly(0),
        caps: Count::exactly(0),
    },
    Row {
        op: ViewOp::AddVolume,
        opcode: ADD_VOLUME,
        mask: WHOLE_LABEL,
        kind: VOLUME,
        rights: Need::Every(VOLUME_RIGHT_ADD),
        words: Count::between(2, ADD_VOLUME_MAX_WORDS as u8),
        caps: Count::exactly(1),
    },
    Row {
        op: ViewOp::InheritView,
        opcode: INHERIT_VIEW,
        mask: WHOLE_LABEL,
        kind: JOB,
        rights: Need::Every(JOB_RIGHT_LAUNCH),
        words: Count::between(1, PATHS_MAX_WORDS as u8),
        caps: Count::exactly(1),
    },
    Row {
        op: ViewOp::ResolveInJob,
        opcode: RESOLVE_COMMAND,
        mask: WHOLE_LABEL,
        kind: JOB,
        rights: Need::Every(JOB_RIGHT_LAUNCH),
        words: Count::between(2, RESOLVE_MAX_WORDS as u8),
        caps: Count::exactly(0),
    },
    Row {
        op: ViewOp::ResolveAppInJob,
        opcode: RESOLVE_APP,
        mask: WHOLE_LABEL,
        kind: JOB,
        rights: Need::Every(JOB_RIGHT_LAUNCH),
        words: Count::between(4, RESOLVE_APP_MAX_WORDS as u8),
        caps: Count::exactly(0),
    },
    Row {
        op: ViewOp::NamedCaps,
        opcode: NAMED_CAPS,
        mask: WHOLE_LABEL,
        kind: SESSIOND,
        rights: Need::Nothing,
        words: Count::between(2, crate::bootstrap::NAMED_ROUND_WORDS as u8),
        caps: Count::between(1, crate::MSG_CAP_SLOTS_MAX as u8),
    },
    Row {
        op: ViewOp::Spaces,
        opcode: SPACES,
        mask: WHOLE_LABEL,
        kind: SESSIOND,
        rights: Need::Nothing,
        words: Count::between(2, crate::bootstrap::NAMED_ROUND_WORDS as u8),
        caps: Count::between(1, crate::MSG_CAP_SLOTS_MAX as u8),
    },
];

/// The table the view service checks every request on both its endpoints
/// against.
pub const TABLE: Table<ViewOp, BadgeLayout> = Table::new(&ROWS);

/// Every label of [`TABLE`].
pub const LABELS: [u64; 17] = [
    ns_labels::NS_LOOKUP,
    ns_labels::NS_STAT,
    ns_labels::NS_READDIR,
    ns_labels::NS_FORWARD,
    INIT,
    RESOLVE_COMMAND,
    RESOLVE_APP,
    JOB_BADGE,
    LAUNCH_VIEW,
    ADOPT_LEADER,
    REFERRALS,
    TICKET,
    VOLUME_PLACER,
    ADD_VOLUME,
    INHERIT_VIEW,
    NAMED_CAPS,
    SPACES,
];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a view-service label has no row, or a row no label"
);

/// The name block at word `at` of `admitted`'s words, in place: its length
/// word, 1 to `max`, then its bytes, packed little-endian and zero-padded to
/// a whole word, and the word after it. `None` when the length is out of
/// range, the words do not hold the bytes, or a padding byte is not zero, so
/// a block read is the one `crate::with_name_block` builds of its bytes.
fn block_at<'a>(
    admitted: &'a Admitted<'_, ViewOp>,
    at: usize,
    max: usize,
) -> Option<(&'a [u8], usize)>
{
    block_of(admitted, at, *admitted.words().get(at)?, max)
}

/// The name block at word `at` of `admitted`'s words as [`block_at`] reads
/// it, its length `len` read by the caller from its length word, which also
/// carries flags.
fn block_of<'a>(
    admitted: &'a Admitted<'_, ViewOp>,
    at: usize,
    len: u64,
    max: usize,
) -> Option<(&'a [u8], usize)>
{
    let len = usize::try_from(len).ok()?;
    if len == 0 || len > max
    {
        return None;
    }
    let first = at.checked_add(1)?;
    let next = first.checked_add(len.div_ceil(8))?;
    let held = admitted
        .data_bytes()
        .get(first.checked_mul(8)?..next.checked_mul(8)?)?;
    let (bytes, padding) = held.split_at_checked(len)?;
    padding.iter().all(|&b| b == 0).then_some((bytes, next))
}

/// The grants an [`INIT`] names with [`VIEW_GRANTS`], [`VIEW_MACHINE_GRANTS`]
/// or both: at least one digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grants<'a>
{
    /// The profile's name, whose grants files the view reads.
    pub profile: &'a [u8],
    /// With [`VIEW_GRANTS`], the SHA-512 of the image grants file's body
    /// that sessiond accepted under the directory's signed index: the view
    /// takes no other body.
    pub image: Option<&'a [u8; 8 * GRANTS_DIGEST_WORDS]>,
    /// With [`VIEW_MACHINE_GRANTS`], the SHA-512 of image policy's grants
    /// ceiling's body that sessiond accepted: the view takes the statement's
    /// grants of the profile only under that body.
    pub ceiling: Option<&'a [u8; 8 * GRANTS_DIGEST_WORDS]>,
}

/// An [`INIT`] request, as [`decode_init`] reads it in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitRequest<'a>
{
    /// The view's flags, of [`VIEW_FLAGS`].
    pub flags: u64,
    /// Charge-only handles to the session-scratch node, which `/temp`,
    /// `/runtime` and in-memory owner storage are charged to, and to the
    /// jobs node, which the leader's `/scratch` is charged to.
    pub charges: [u64; 2],
    /// The session's owner root, when it holds owner storage.
    pub owner_root: Option<u64>,
    /// With [`VIEW_MACHINE_SET`], the verified-index handle on the machine's
    /// provisioning statement, the view's to read `apps.set` through and to
    /// delete. sessiond opened it on a statement no older than any a session
    /// of this boot ran on, so the view compares no `sequence`.
    pub machine: Option<u64>,
    /// The profile's grants, with [`VIEW_GRANTS`] or [`VIEW_MACHINE_GRANTS`].
    pub grants: Option<Grants<'a>>,
    sets: [&'a [u8]; SETS_MAX],
    set_count: usize,
}

impl<'a> InitRequest<'a>
{
    /// The request of `flags`, `sets` in the profile's order, the charge
    /// handles `charges`, `owner_root`, `machine` and `grants`; `None` when a
    /// flag is not of [`VIEW_FLAGS`], an owner root comes with
    /// [`VIEW_OWNER_IN_MEMORY`], [`VIEW_MACHINE_SET`] is set without a
    /// statement's handle or a handle comes without it, [`VIEW_GRANTS`] is set
    /// without an image grants digest or one comes without it,
    /// [`VIEW_MACHINE_GRANTS`] likewise for a ceiling digest or is set
    /// without [`VIEW_MACHINE_SET`], grants come with neither digest, there
    /// are more than [`SETS_MAX`] sets, a path is empty or longer than
    /// [`SET_PATH_MAX`], or the grants' profile name is empty or longer than
    /// [`PROFILE_NAME_MAX`].
    #[must_use]
    pub fn new(
        flags: u64,
        sets: &[&'a [u8]],
        charges: [u64; 2],
        owner_root: Option<u64>,
        machine: Option<u64>,
        grants: Option<Grants<'a>>,
    ) -> Option<Self>
    {
        if flags & !VIEW_FLAGS != 0
            || sets.len() > SETS_MAX
            || (flags & VIEW_OWNER_IN_MEMORY != 0 && owner_root.is_some())
            || (flags & VIEW_MACHINE_SET != 0) != machine.is_some()
            || (flags & VIEW_GRANTS != 0) != grants.is_some_and(|g| g.image.is_some())
            || (flags & VIEW_MACHINE_GRANTS != 0) != grants.is_some_and(|g| g.ceiling.is_some())
            || (flags & VIEW_MACHINE_GRANTS != 0 && flags & VIEW_MACHINE_SET == 0)
            || grants.is_some_and(|g| {
                g.profile.is_empty()
                    || g.profile.len() > PROFILE_NAME_MAX
                    || (g.image.is_none() && g.ceiling.is_none())
            })
        {
            return None;
        }
        let mut held: [&[u8]; SETS_MAX] = [&[]; SETS_MAX];
        for (slot, &path) in held.iter_mut().zip(sets)
        {
            if path.is_empty() || path.len() > SET_PATH_MAX
            {
                return None;
            }
            *slot = path;
        }
        Some(Self {
            flags,
            charges,
            owner_root,
            machine,
            grants,
            sets: held,
            set_count: sets.len(),
        })
    }

    /// The sets' install paths, in the profile's order.
    pub fn sets(&self) -> impl Iterator<Item = &'a [u8]>
    {
        self.sets.into_iter().take(self.set_count)
    }
}

/// Read an [`INIT`] the gate admitted, its set paths in place.
///
/// # Errors
///
/// `viewd_errors::INVALID_ARGUMENT` for a flag outside [`VIEW_FLAGS`], an
/// owner root beside [`VIEW_OWNER_IN_MEMORY`], [`VIEW_MACHINE_SET`]
/// without a third cap or a fourth cap without it, [`VIEW_MACHINE_GRANTS`]
/// without [`VIEW_MACHINE_SET`], a set count past [`SETS_MAX`], a set path
/// that is not a name block of 1 to [`SET_PATH_MAX`] bytes, with
/// [`VIEW_GRANTS`] or [`VIEW_MACHINE_GRANTS`] a profile name that is not a
/// name block of 1 to [`PROFILE_NAME_MAX`] bytes or a digest past the words,
/// or a word after the last block. The caller deletes the request's caps on
/// a refusal.
pub fn decode_init<'a>(admitted: &'a Admitted<'_, ViewOp>) -> Result<InitRequest<'a>, u64>
{
    let invalid = viewd_errors::INVALID_ARGUMENT;
    let flags = admitted.word(0);
    let count = usize::try_from(admitted.word(1)).map_err(|_| invalid)?;
    // The gate admits two to four caps: the charges, then the owner root
    // and the handle, each when the request carries one.
    let (&[scratch, jobs], rest) = admitted.caps().split_first_chunk().ok_or(invalid)?;
    let machine_set = flags & VIEW_MACHINE_SET != 0;
    let (owner_root, machine) = match (machine_set, rest)
    {
        (false, &[]) => (None, None),
        (false, &[root]) => (Some(root), None),
        (true, &[handle]) => (None, Some(handle)),
        (true, &[root, handle]) => (Some(root), Some(handle)),
        _ => return Err(invalid),
    };
    if flags & !VIEW_FLAGS != 0
        || count > SETS_MAX
        || (flags & VIEW_OWNER_IN_MEMORY != 0 && owner_root.is_some())
        || (flags & VIEW_MACHINE_GRANTS != 0 && !machine_set)
    {
        return Err(invalid);
    }
    let mut at = 2;
    let mut request = InitRequest {
        flags,
        charges: [scratch, jobs],
        owner_root,
        machine,
        grants: None,
        sets: [&[]; SETS_MAX],
        set_count: count,
    };
    for slot in request.sets.iter_mut().take(count)
    {
        let (path, next) = block_at(admitted, at, SET_PATH_MAX).ok_or(invalid)?;
        *slot = path;
        at = next;
    }
    if flags & (VIEW_GRANTS | VIEW_MACHINE_GRANTS) != 0
    {
        let (profile, next) = block_at(admitted, at, PROFILE_NAME_MAX).ok_or(invalid)?;
        at = next;
        // Each digest present, the image grants' first, in the words after
        // the block.
        let mut digest = |flag: u64| -> Result<Option<&'a [u8; 8 * GRANTS_DIGEST_WORDS]>, u64> {
            if flags & flag == 0
            {
                return Ok(None);
            }
            let end = at.checked_add(GRANTS_DIGEST_WORDS).ok_or(invalid)?;
            let bytes = admitted
                .data_bytes()
                .get(at.checked_mul(8).ok_or(invalid)?..end.checked_mul(8).ok_or(invalid)?)
                .and_then(|bytes| <&[u8; 8 * GRANTS_DIGEST_WORDS]>::try_from(bytes).ok())
                .ok_or(invalid)?;
            at = end;
            Ok(Some(bytes))
        };
        let image = digest(VIEW_GRANTS)?;
        let ceiling = digest(VIEW_MACHINE_GRANTS)?;
        request.grants = Some(Grants {
            profile,
            image,
            ceiling,
        });
    }
    if at != admitted.words().len()
    {
        return Err(invalid);
    }
    Ok(request)
}

/// The message of `request`, as sessiond sends it: [`decode_init`] reads it
/// back as `request`.
#[must_use]
#[expect(
    clippy::large_stack_frames,
    reason = "the request's words at their longest (512 B) and the builder's moves, which hold               several copies of the message (568 B each) at once; on the sessiond thread that               starts a session's view service, or a host test's"
)]
pub fn init_message(request: &InitRequest<'_>) -> IpcMessage
{
    let mut words = [0u64; INIT_MAX_WORDS];
    words[0] = request.flags;
    words[1] = request.set_count as u64;
    let mut at = 2;
    for path in request.sets()
    {
        // Each path is 1 to SET_PATH_MAX bytes (`InitRequest::new`) and the words
        // hold SETS_MAX blocks at their longest, so every block is written.
        at =
            crate::procmgr_labels::put_name_block(&mut words, at, path, SET_PATH_MAX).unwrap_or(at);
    }
    if let Some(grants) = request.grants
    {
        // The name is 1 to PROFILE_NAME_MAX bytes (`InitRequest::new`) and the
        // words hold its block and both digests after the sets' at their
        // longest.
        at =
            crate::procmgr_labels::put_name_block(&mut words, at, grants.profile, PROFILE_NAME_MAX)
                .unwrap_or(at);
        for digest in [grants.image, grants.ceiling].into_iter().flatten()
        {
            if crate::procmgr_labels::put_digest(&mut words, at, digest).is_some()
            {
                at = at.saturating_add(GRANTS_DIGEST_WORDS);
            }
        }
    }
    let mut msg = IpcMessage::builder(INIT)
        .words(0, words.get(..at).unwrap_or_default())
        .build();
    let [scratch, jobs] = request.charges;
    match (request.owner_root, request.machine)
    {
        (Some(root), Some(handle)) => msg.replace_caps(&[scratch, jobs, root, handle]),
        (Some(cap), None) | (None, Some(cap)) => msg.replace_caps(&[scratch, jobs, cap]),
        (None, None) => msg.replace_caps(&[scratch, jobs]),
    }
    msg
}

/// The counts an [`INIT`] reply carries beside the leader's root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitAnswer
{
    /// The apps `/apps` lists.
    pub apps: u64,
    /// The names `/commands` lists.
    pub commands: u64,
    /// The set rows the composition refused, each logged.
    pub refused: u64,
}

impl InitAnswer
{
    /// The reply carrying the answer and the leader's root `root`.
    #[must_use]
    pub fn reply(self, root: u64) -> IpcMessage
    {
        IpcMessage::builder(viewd_errors::SUCCESS)
            .word(0, self.apps)
            .word(1, self.commands)
            .word(2, self.refused)
            .cap(root)
            .build()
    }

    /// The answer of a reply to [`INIT`]: `SUCCESS` with three data words and
    /// one cap, the root; `None` for any other reply.
    #[must_use]
    pub fn from_reply(reply: &IpcMessage) -> Option<(Self, u64)>
    {
        match (reply.label, reply.words(), reply.caps())
        {
            (viewd_errors::SUCCESS, &[apps, commands, refused], &[root]) => Some((
                Self {
                    apps,
                    commands,
                    refused,
                },
                root,
            )),
            _ => None,
        }
    }
}

/// Read a [`RESOLVE_COMMAND`] the gate admitted: the name, in place.
///
/// # Errors
///
/// `viewd_errors::INVALID_ARGUMENT` for a name that is not a name block of 1
/// to [`COMMAND_NAME_MAX`] bytes, or a word after it.
pub fn decode_resolve<'a>(admitted: &'a Admitted<'_, ViewOp>) -> Result<&'a [u8], u64>
{
    match block_at(admitted, 0, COMMAND_NAME_MAX)
    {
        Some((name, next)) if next == admitted.words().len() => Ok(name),
        _ => Err(viewd_errors::INVALID_ARGUMENT),
    }
}

/// The message of a [`RESOLVE_COMMAND`] of `name`; `None` when `name` is
/// empty or longer than [`COMMAND_NAME_MAX`].
#[must_use]
pub fn resolve_message(name: &[u8]) -> Option<IpcMessage>
{
    crate::with_name_block(
        IpcMessage::builder(RESOLVE_COMMAND),
        0,
        name,
        COMMAND_NAME_MAX,
    )
    .map(crate::IpcMessageBuilder::build)
}

/// How a [`RESOLVE_APP`] names the entry it resolves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryBy<'a>
{
    /// By the entry's name.
    Name(&'a [u8]),
    /// By the seal path of the entry's executable ([`RESOLVE_BY_EXEC`]).
    Exec(&'a [u8]),
}

/// Read a [`RESOLVE_APP`] the gate admitted: the identifier and how the
/// entry is named, in place.
///
/// # Errors
///
/// `viewd_errors::INVALID_ARGUMENT` for an identifier that is not a name
/// block of 1 to `CREATE_APP_IDENTIFIER_MAX` bytes, its length word holding a
/// bit set past the length but [`RESOLVE_BY_EXEC`], an entry name that is
/// not one of 1 to `CREATE_APP_ENTRY_MAX` bytes after it, or with
/// [`RESOLVE_BY_EXEC`] an executable path that is not one of 1 to
/// [`RESOLVE_EXEC_MAX`] bytes, or a word after them.
pub fn decode_resolve_app<'a>(
    admitted: &'a Admitted<'_, ViewOp>,
) -> Result<(&'a [u8], EntryBy<'a>), u64>
{
    let invalid = viewd_errors::INVALID_ARGUMENT;
    let head = admitted.word(0);
    let by_exec = head & RESOLVE_BY_EXEC != 0;
    let (identifier, next) = block_of(
        admitted,
        0,
        head & !RESOLVE_BY_EXEC,
        CREATE_APP_IDENTIFIER_MAX,
    )
    .ok_or(invalid)?;
    let max = if by_exec
    {
        RESOLVE_EXEC_MAX
    }
    else
    {
        CREATE_APP_ENTRY_MAX
    };
    match block_at(admitted, next, max)
    {
        Some((name, end)) if end == admitted.words().len() =>
        {
            let by = if by_exec
            {
                EntryBy::Exec(name)
            }
            else
            {
                EntryBy::Name(name)
            };
            Ok((identifier, by))
        }
        _ => Err(invalid),
    }
}

/// The message of a [`RESOLVE_APP`] of the entry `entry` of the app
/// `identifier`; `None` when either is empty or longer than its bound.
#[must_use]
pub fn resolve_app_message(identifier: &[u8], entry: &[u8]) -> Option<IpcMessage>
{
    if entry.len() > CREATE_APP_ENTRY_MAX
    {
        return None;
    }
    app_message(identifier, 0, entry)
}

/// The message of a [`RESOLVE_APP`] of the entry of the app `identifier`
/// that runs the executable `exec` ([`RESOLVE_BY_EXEC`]); `None` when
/// either is empty or longer than its bound, or their blocks do not fit
/// one message.
#[must_use]
pub fn resolve_exec_message(identifier: &[u8], exec: &[u8]) -> Option<IpcMessage>
{
    if exec.len() > RESOLVE_EXEC_MAX
    {
        return None;
    }
    app_message(identifier, RESOLVE_BY_EXEC, exec)
}

/// The message of a [`RESOLVE_APP`] of the identifier `identifier`, whose
/// length word carries `flags`, then the block of `second`; `None` when
/// either is empty, the identifier longer than its bound, or the blocks do
/// not fit one message. The caller has bounded `second`.
#[expect(
    clippy::large_stack_frames,
    reason = "the builder's moves between its steps hold several copies of the message (568 B \
              each) at once; on its caller's stack, 32 KiB at the smallest (a std process's main \
              thread)"
)]
fn app_message(identifier: &[u8], flags: u64, second: &[u8]) -> Option<IpcMessage>
{
    // The second block follows the identifier's length word and its bytes,
    // the same layout `crate::with_name_block` writes.
    let at = identifier.len().div_ceil(8).saturating_add(1);
    let end = at
        .saturating_add(1)
        .saturating_add(second.len().div_ceil(8));
    if identifier.is_empty()
        || identifier.len() > CREATE_APP_IDENTIFIER_MAX
        || second.is_empty()
        || end > MSG_DATA_WORDS_MAX
    {
        return None;
    }
    Some(
        IpcMessage::builder(RESOLVE_APP)
            .word(0, identifier.len() as u64 | flags)
            .bytes(1, identifier)
            .word(at, second.len() as u64)
            .bytes(at.saturating_add(1), second)
            .build(),
    )
}

/// The data words of a [`RESOLVE_COMMAND`] reply: whether the entry is
/// interpreted, then the app block `CREATE_FROM_APP` takes for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolveAnswer<'a>
{
    /// Whether the entry is interpreted ([`RESOLVED_INTERPRETED`]).
    pub interpreted: bool,
    /// The pin of the root the app's seal chains to.
    pub pin: [u8; 64],
    /// The app's seal hash.
    pub seal_hash: [u8; 64],
    /// The app's identifier.
    pub identifier: &'a [u8],
    /// The entry's name.
    pub entry: &'a [u8],
}

impl<'a> ResolveAnswer<'a>
{
    /// The app block of the answer, as `CREATE_FROM_APP` takes it.
    #[must_use]
    pub const fn target(&self) -> AppTarget<'a>
    {
        AppTarget::Entry {
            pin: self.pin,
            seal_hash: self.seal_hash,
            identifier: self.identifier,
            entry: self.entry,
        }
    }

    /// Whether it answers a [`RESOLVE_APP`] of the entry named `entry` of the
    /// app `identifier`: it names both. An asker by name checks it, since the
    /// answer decides what `CREATE_FROM_APP` runs.
    #[must_use]
    pub fn answers(&self, identifier: &[u8], entry: &[u8]) -> bool
    {
        self.identifier == identifier && self.entry == entry
    }

    /// The reply carrying the answer, the app's directory `directory` and,
    /// for an interpreted entry, its interpreter's directory
    /// `interpreter`; `None` when the app block does not encode (an
    /// identifier or an entry name empty or too long) or `interpreter` is
    /// given for an entry that is not interpreted, or not for one that is.
    #[must_use]
    #[expect(
        clippy::large_stack_frames,
        reason = "the reply's words (472 B) and the reply (576 B); on the view service's \
                  request thread's stack or a host test's"
    )]
    pub fn reply(&self, directory: u64, interpreter: Option<u64>) -> Option<IpcMessage>
    {
        if interpreter.is_some() != self.interpreted
        {
            return None;
        }
        let mut words = [0u64; RESOLVE_REPLY_MAX_WORDS];
        let (flags, block) = words.split_first_mut()?;
        let block: &mut [u64; APP_TARGET_MAX_WORDS] = block.try_into().ok()?;
        let count = self.target().encode(block)?;
        if self.interpreted
        {
            *flags = RESOLVED_INTERPRETED;
        }
        let mut msg = IpcMessage::builder(viewd_errors::SUCCESS)
            .words(0, words.get(..=count)?)
            .build();
        let caps = [directory, interpreter.unwrap_or(0)];
        msg.replace_caps(caps.get(..if self.interpreted { 2 } else { 1 })?);
        Some(msg)
    }

    /// The answer of a reply to [`RESOLVE_COMMAND`]: `SUCCESS` with known
    /// flags, an app block that decodes with its names zero-padded, as
    /// [`Self::reply`] builds it, and nothing after it, and one cap, or two for
    /// an interpreted entry; `None` for any other reply.
    #[must_use]
    pub fn from_reply(reply: &'a IpcMessage) -> Option<Self>
    {
        let flags = reply.word(0);
        if reply.label != viewd_errors::SUCCESS || flags & !RESOLVED_INTERPRETED != 0
        {
            return None;
        }
        let interpreted = flags & RESOLVED_INTERPRETED != 0;
        let caps = if interpreted { 2 } else { 1 };
        let names = 1 + 2 * APP_DIGEST_WORDS;
        let (identifier, entry) = crate::procmgr_labels::entry_names(reply, names)?;
        let entry_at = names
            .saturating_add(1)
            .saturating_add(identifier.len().div_ceil(8));
        let end = entry_at
            .saturating_add(1)
            .saturating_add(entry.len().div_ceil(8));
        if reply.caps().len() != caps
            || reply.word_count() != end
            || !padding_is_zero(reply, names, identifier.len())
            || !padding_is_zero(reply, entry_at, entry.len())
        {
            return None;
        }
        Some(Self {
            interpreted,
            pin: crate::procmgr_labels::digest_at(reply, 1),
            seal_hash: crate::procmgr_labels::digest_at(reply, 1 + APP_DIGEST_WORDS),
            identifier,
            entry,
        })
    }
}

/// The session paths of a [`JOB_BADGE`] or a [`LAUNCH_VIEW`], as
/// [`decode_paths`] and [`decode_launch`] read them in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Paths<'a>
{
    paths: [&'a [u8]; PATHS_MAX],
    count: usize,
}

/// The data words of `paths`' name blocks after `data[0]`.
fn blocks_words(paths: &[&[u8]]) -> usize
{
    paths.iter().fold(0usize, |words, path| {
        words
            .saturating_add(1)
            .saturating_add(path.len().div_ceil(8))
    })
}

impl<'a> Paths<'a>
{
    /// The paths `paths`, in order; `None` past [`PATHS_MAX`] paths, for a
    /// path that is empty or longer than [`SESSION_PATH_MAX`], or for paths
    /// whose blocks do not fit one message after `data[0]`.
    #[must_use]
    pub fn new(paths: &[&'a [u8]]) -> Option<Self>
    {
        if paths.len() > PATHS_MAX || blocks_words(paths) >= MSG_DATA_WORDS_MAX
        {
            return None;
        }
        let mut held: [&[u8]; PATHS_MAX] = [&[]; PATHS_MAX];
        for (slot, &path) in held.iter_mut().zip(paths)
        {
            if path.is_empty() || path.len() > SESSION_PATH_MAX
            {
                return None;
            }
            *slot = path;
        }
        Some(Self {
            paths: held,
            count: paths.len(),
        })
    }

    /// The paths, in order.
    pub fn iter(&self) -> impl Iterator<Item = &'a [u8]> + Clone + use<'a>
    {
        self.paths.into_iter().take(self.count)
    }

    /// The request of `label` carrying the paths, the flags `flags` in
    /// `data[0]`, the working directory `cwd` when there is one, and `caps`;
    /// the caller has checked that `cwd` fits ([`Self::fits`]).
    fn message(&self, label: u64, (flags, cwd): (u64, Option<&[u8]>), caps: &[u64]) -> IpcMessage
    {
        let mut words = [0u64; MSG_DATA_WORDS_MAX];
        words[0] = self.count as u64 | flags | cwd.map_or(0, |_| LAUNCH_CWD);
        let mut at = 1;
        // Each path is 1 to SESSION_PATH_MAX bytes and their blocks fit after
        // data[0] (`Self::new`), and the caller checked the working
        // directory's, so every block is written.
        for path in self.iter()
        {
            at = crate::procmgr_labels::put_name_block(&mut words, at, path, SESSION_PATH_MAX)
                .unwrap_or(at);
        }
        if let Some(cwd) = cwd
        {
            at = crate::procmgr_labels::put_name_block(&mut words, at, cwd, CWD_PATH_MAX)
                .unwrap_or(at);
        }
        let mut msg = IpcMessage::builder(label)
            .words(0, words.get(..at).unwrap_or_default())
            .build();
        msg.replace_caps(caps);
        msg
    }

    /// Whether the working directory `cwd` fits a request with the paths:
    /// 1 to [`CWD_PATH_MAX`] bytes, its block within the message's words.
    fn fits(&self, cwd: &[u8]) -> bool
    {
        let words = blocks_words(&[cwd]).saturating_add(blocks_words(
            self.paths.get(..self.count).unwrap_or_default(),
        ));
        !cwd.is_empty() && cwd.len() <= CWD_PATH_MAX && words < MSG_DATA_WORDS_MAX
    }
}

/// The `count` paths at `data[1]` on of `admitted`, in place, and the word
/// after the last.
fn paths_at<'a>(admitted: &'a Admitted<'_, ViewOp>, count: u64) -> Result<(Paths<'a>, usize), u64>
{
    let invalid = viewd_errors::INVALID_ARGUMENT;
    let count = usize::try_from(count).map_err(|_| invalid)?;
    if count > PATHS_MAX
    {
        return Err(invalid);
    }
    let mut paths = Paths {
        paths: [&[]; PATHS_MAX],
        count,
    };
    let mut at = 1;
    for slot in paths.paths.iter_mut().take(count)
    {
        let (path, next) = block_at(admitted, at, SESSION_PATH_MAX).ok_or(invalid)?;
        *slot = path;
        at = next;
    }
    Ok((paths, at))
}

/// Read the session paths of a [`JOB_BADGE`] the gate admitted, in place.
///
/// # Errors
///
/// `viewd_errors::INVALID_ARGUMENT` for a count past [`PATHS_MAX`], a path
/// that is not a name block of 1 to [`SESSION_PATH_MAX`] bytes, or a word
/// after the last block. The caller deletes the request's caps on a refusal.
pub fn decode_paths<'a>(admitted: &'a Admitted<'_, ViewOp>) -> Result<Paths<'a>, u64>
{
    let (paths, at) = paths_at(admitted, admitted.word(0))?;
    if at != admitted.words().len()
    {
        return Err(viewd_errors::INVALID_ARGUMENT);
    }
    Ok(paths)
}

/// A [`LAUNCH_VIEW`] request, as [`decode_launch`] reads it in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaunchRequest<'a>
{
    /// The session paths the launch names.
    pub paths: Paths<'a>,
    /// The working directory's session path, when the launch names one.
    pub cwd: Option<&'a [u8]>,
    /// Whether the launch grants the entry's own path asks too
    /// ([`LAUNCH_ASKS`]).
    pub asks: bool,
}

impl LaunchRequest<'_>
{
    /// The message of the [`LAUNCH_VIEW`] for the child of the launcher
    /// handle `launcher`: [`decode_launch`] reads it back as `self`. `None`
    /// for a working directory that is empty, longer than [`CWD_PATH_MAX`]
    /// or past the message's words.
    #[must_use]
    pub fn message(&self, launcher: u64) -> Option<IpcMessage>
    {
        if self.cwd.is_some_and(|cwd| !self.paths.fits(cwd))
        {
            return None;
        }
        let flags = if self.asks { LAUNCH_ASKS } else { 0 };
        Some(
            self.paths
                .message(LAUNCH_VIEW, (flags, self.cwd), &[launcher]),
        )
    }
}

/// Read a [`LAUNCH_VIEW`] the gate admitted, in place.
///
/// # Errors
///
/// `viewd_errors::INVALID_ARGUMENT` for a `data[0]` with a bit set past the
/// count but [`LAUNCH_CWD`] and [`LAUNCH_ASKS`], a count past [`PATHS_MAX`], a path that is not
/// a name block of 1 to [`SESSION_PATH_MAX`] bytes, a working directory that
/// is not one of 1 to [`CWD_PATH_MAX`] bytes, or a word after the last
/// block. The caller deletes the request's caps on a refusal.
pub fn decode_launch<'a>(admitted: &'a Admitted<'_, ViewOp>) -> Result<LaunchRequest<'a>, u64>
{
    let invalid = viewd_errors::INVALID_ARGUMENT;
    let head = admitted.word(0);
    let (paths, at) = paths_at(admitted, head & !(LAUNCH_CWD | LAUNCH_ASKS))?;
    let (cwd, end) = if head & LAUNCH_CWD == 0
    {
        (None, at)
    }
    else
    {
        let (cwd, next) = block_at(admitted, at, CWD_PATH_MAX).ok_or(invalid)?;
        (Some(cwd), next)
    };
    if end != admitted.words().len()
    {
        return Err(invalid);
    }
    Ok(LaunchRequest {
        paths,
        cwd,
        asks: head & LAUNCH_ASKS != 0,
    })
}

/// The message of a [`JOB_BADGE`] of the ceiling `paths` whose `/scratch`
/// is charged through the charge-only handle `charge`: [`decode_paths`]
/// reads it back as `paths`.
#[must_use]
pub fn job_badge_message(paths: &Paths<'_>, charge: u64) -> IpcMessage
{
    paths.message(JOB_BADGE, (0, None), &[charge])
}

/// The message of a [`LAUNCH_VIEW`] naming `paths` and the working
/// directory `cwd` for the child of the launcher handle `launcher`:
/// [`decode_launch`] reads it back as built. `None` for a `cwd` that is
/// empty, longer than [`CWD_PATH_MAX`] or past the message's words.
#[must_use]
pub fn launch_view_message(
    paths: &Paths<'_>,
    cwd: Option<&[u8]>,
    launcher: u64,
) -> Option<IpcMessage>
{
    LaunchRequest {
        paths: *paths,
        cwd,
        asks: false,
    }
    .message(launcher)
}

/// Read the working directory of an [`INHERIT_VIEW`] the gate admitted, in
/// place: `None` when it names none.
///
/// # Errors
///
/// `viewd_errors::INVALID_ARGUMENT` for a `data[0]` with a bit set but
/// [`LAUNCH_CWD`], a working directory that is not a name block of 1 to
/// [`CWD_PATH_MAX`] bytes, or a word after it. The caller deletes the
/// request's caps on a refusal.
pub fn decode_inherit<'a>(admitted: &'a Admitted<'_, ViewOp>) -> Result<Option<&'a [u8]>, u64>
{
    let invalid = viewd_errors::INVALID_ARGUMENT;
    let (cwd, end) = match admitted.word(0)
    {
        0 => (None, 1),
        LAUNCH_CWD =>
        {
            let (cwd, next) = block_at(admitted, 1, CWD_PATH_MAX).ok_or(invalid)?;
            (Some(cwd), next)
        }
        _ => return Err(invalid),
    };
    if end != admitted.words().len()
    {
        return Err(invalid);
    }
    Ok(cwd)
}

/// The message of an [`INHERIT_VIEW`] naming the working directory `cwd`
/// for the child of the launcher handle `launcher`: [`decode_inherit`]
/// reads it back as built. `None` for a `cwd` that is empty or longer
/// than [`CWD_PATH_MAX`].
#[must_use]
pub fn inherit_view_message(cwd: Option<&[u8]>, launcher: u64) -> Option<IpcMessage>
{
    let none = Paths {
        paths: [&[]; PATHS_MAX],
        count: 0,
    };
    if cwd.is_some_and(|cwd| !none.fits(cwd))
    {
        return None;
    }
    Some(none.message(INHERIT_VIEW, (0, cwd), &[launcher]))
}

/// Read the instance of an [`ADOPT_LEADER`] the gate admitted, in place.
///
/// # Errors
///
/// `viewd_errors::INVALID_ARGUMENT` for an instance that is not a name block
/// of 1 to [`INSTANCE_MAX`] bytes, or a word after it. The caller deletes
/// the request's caps on a refusal.
pub fn decode_adopt<'a>(admitted: &'a Admitted<'_, ViewOp>) -> Result<&'a [u8], u64>
{
    let invalid = viewd_errors::INVALID_ARGUMENT;
    let (instance, end) = block_at(admitted, 0, INSTANCE_MAX).ok_or(invalid)?;
    if end != admitted.words().len()
    {
        return Err(invalid);
    }
    Ok(instance)
}

/// The message of an [`ADOPT_LEADER`] naming the instance `instance` and
/// handing over `installer` and the launcher handle
/// `query`: [`decode_adopt`] reads it back as `instance`. `None` for an
/// instance that is empty or longer than [`INSTANCE_MAX`].
#[must_use]
pub fn adopt_leader_message(instance: &[u8], installer: u64, query: u64) -> Option<IpcMessage>
{
    if instance.is_empty() || instance.len() > INSTANCE_MAX
    {
        return None;
    }
    let mut msg = IpcMessage::builder(ADOPT_LEADER)
        .word(0, instance.len() as u64)
        .bytes(1, instance)
        .build();
    msg.replace_caps(&[installer, query]);
    Some(msg)
}

/// Read the name and the root of an [`ADD_VOLUME`] the gate admitted, in
/// place: the name's block and the request's one cap.
///
/// # Errors
///
/// `viewd_errors::INVALID_ARGUMENT` for a name that is not a name block of
/// 1 to [`VOLUME_NAME_MAX`] bytes, or a word after it. Whether the name is
/// of the entry-name form is the view service's to check. The caller deletes
/// the request's cap on a refusal.
pub fn decode_add_volume<'a>(admitted: &'a Admitted<'_, ViewOp>) -> Result<(&'a [u8], u64), u64>
{
    let invalid = viewd_errors::INVALID_ARGUMENT;
    let (name, end) = block_at(admitted, 0, VOLUME_NAME_MAX).ok_or(invalid)?;
    let &[root] = admitted.caps()
    else
    {
        return Err(invalid);
    };
    if end != admitted.words().len()
    {
        return Err(invalid);
    }
    Ok((name, root))
}

/// The message of an [`ADD_VOLUME`] placing `root` at `name`:
/// [`decode_add_volume`] reads it back as `(name, root)`. `None` for a
/// name that is empty or longer than [`VOLUME_NAME_MAX`].
#[must_use]
pub fn add_volume_message(name: &[u8], root: u64) -> Option<IpcMessage>
{
    if name.is_empty() || name.len() > VOLUME_NAME_MAX
    {
        return None;
    }
    Some(
        IpcMessage::builder(ADD_VOLUME)
            .word(0, name.len() as u64)
            .bytes(1, name)
            .cap(root)
            .build(),
    )
}

/// The named caps of a [`NAMED_CAPS`] request, each with its name, in the
/// request's order, read as `crate::bootstrap::unpack_named` reads a named
/// round of its caps.
///
/// # Errors
///
/// `viewd_errors::INVALID_ARGUMENT` for no cap or more than
/// `MSG_CAP_SLOTS_MAX`, a cap of `0`, which names no capability and which
/// neither a builder writes nor the kernel delivers, words
/// `unpack_named` refuses, or a name an earlier cap of the request carries.
/// Whether a name is of a named capability's form or the floor's, and
/// whether an earlier request carried it, is the view service's to check. The caller deletes the
/// request's caps on a refusal.
pub fn decode_named_caps(
    admitted: &Admitted<'_, ViewOp>,
) -> Result<crate::bootstrap::NamedWindow, u64>
{
    named_window(admitted)
}

/// The roots of a [`SPACES`] request, each with its space's name, in the
/// request's order, read as [`decode_named_caps`] reads its caps.
///
/// # Errors
///
/// As [`decode_named_caps`]. Whether a name is of the entry-name form, a
/// root an endpoint cap with Send and Grant, and whether an earlier request
/// carried the name, is the view service's to check. The caller deletes the
/// request's caps on a refusal.
pub fn decode_spaces(admitted: &Admitted<'_, ViewOp>)
-> Result<crate::bootstrap::NamedWindow, u64>
{
    named_window(admitted)
}

/// The window of a named round of [`NAMED_CAPS`] or [`SPACES`], as
/// [`decode_named_caps`] states: the one read of both decoders, and of
/// `property::viewd::viewd_requests_hold_on`.
#[expect(
    clippy::large_stack_frames,
    reason = "the request's `BootstrapRound` copy (568 B) and the `NamedWindow` read from it \
              (300 B), with their moves; on the view service's request thread's stack or a host \
              test's"
)]
pub(crate) fn named_window(
    admitted: &Admitted<'_, ViewOp>,
) -> Result<crate::bootstrap::NamedWindow, u64>
{
    let invalid = viewd_errors::INVALID_ARGUMENT;
    let caps = admitted.caps();
    let words = admitted.words();
    // A fixed walk of every slot a message holds, which a proof unrolls
    // whatever the count.
    if caps.is_empty()
        || caps.len() > crate::MSG_CAP_SLOTS_MAX
        || (0..crate::MSG_CAP_SLOTS_MAX).any(|i| caps.get(i) == Some(&0))
    {
        return Err(invalid);
    }
    let mut round = crate::bootstrap::BootstrapRound {
        caps: [0; crate::MSG_CAP_SLOTS_MAX],
        cap_count: caps.len(),
        data: [0; MSG_DATA_WORDS_MAX],
        data_words: words.len(),
        done: true,
    };
    round
        .caps
        .get_mut(..caps.len())
        .ok_or(invalid)?
        .copy_from_slice(caps);
    round
        .data
        .get_mut(..words.len())
        .ok_or(invalid)?
        .copy_from_slice(words);
    let window = crate::bootstrap::unpack_named(&round).map_err(|_| invalid)?;
    for later in 1..crate::MSG_CAP_SLOTS_MAX
    {
        for earlier in 0..later
        {
            if let (Some((name, _)), Some((other, _))) =
                (window.entry(later), window.entry(earlier))
                && name == other
            {
                return Err(invalid);
            }
        }
    }
    Ok(window)
}

/// The message of a [`NAMED_CAPS`] handing over `caps`, `names[i]` naming
/// `caps[i]`: [`decode_named_caps`] reads it back as those pairs. `None`
/// when `caps` is empty, or `crate::bootstrap::pack_named` packs no round of
/// them.
#[must_use]
pub fn named_caps_message(names: &[&[u8]], caps: &[u64]) -> Option<IpcMessage>
{
    named_message(NAMED_CAPS, names, caps)
}

/// The message of a [`SPACES`] handing over the roots `roots`, `names[i]`
/// naming `roots[i]`: [`decode_spaces`] reads it back as those pairs.
/// `None` as for [`named_caps_message`].
#[must_use]
pub fn spaces_message(names: &[&[u8]], roots: &[u64]) -> Option<IpcMessage>
{
    named_message(SPACES, names, roots)
}

/// The named round of `caps` under `names` as a request of `label`.
#[expect(
    clippy::large_stack_frames,
    reason = "the packed `NamedRound` and `pack_named`'s name buffer, the message builder, its \
              copies and the built `msg` (an `IpcMessage`, 568 B each); on its caller's stack, \
              a sessiond thread's or a host test's"
)]
fn named_message(label: u64, names: &[&[u8]], caps: &[u64]) -> Option<IpcMessage>
{
    if caps.is_empty()
    {
        return None;
    }
    let round = crate::bootstrap::pack_named(names, caps)?;
    let mut msg = IpcMessage::builder(label).words(0, round.data()).build();
    msg.replace_caps(round.caps());
    Some(msg)
}

/// A [`REFERRALS`] request, as [`decode_referrals`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferralsRequest
{
    /// [`REFERRAL_NEXT`]: the first pending referral after the ticket
    /// `after`.
    Next
    {
        /// The ticket after which to read; 0 for the first.
        after: u64,
    },
    /// [`REFERRAL_REFUSE`]: refuse the pending referral `ticket`.
    Refuse
    {
        /// The ticket.
        ticket: u64,
    },
    /// [`REFERRAL_WATCH`]: keep `signal`, the leader's.
    Watch
    {
        /// The leader's signal, the request's cap[0].
        signal: u64,
    },
}

/// Read a [`REFERRALS`] request the gate admitted.
///
/// # Errors
///
/// `viewd_errors::INVALID_ARGUMENT` for an unknown verb, a cap on
/// [`REFERRAL_NEXT`] or [`REFERRAL_REFUSE`], or a [`REFERRAL_WATCH`]
/// without one or with a `data[1]` other than zero. The caller deletes the
/// request's caps on a refusal.
pub fn decode_referrals(admitted: &Admitted<'_, ViewOp>) -> Result<ReferralsRequest, u64>
{
    let argument = admitted.word(1);
    match (admitted.word(0), admitted.caps())
    {
        (REFERRAL_NEXT, []) => Ok(ReferralsRequest::Next { after: argument }),
        (REFERRAL_REFUSE, []) => Ok(ReferralsRequest::Refuse { ticket: argument }),
        (REFERRAL_WATCH, &[signal]) if argument == 0 => Ok(ReferralsRequest::Watch { signal }),
        _ => Err(viewd_errors::INVALID_ARGUMENT),
    }
}

/// The message of the [`REFERRALS`] request `request`: [`decode_referrals`]
/// reads it back as `request`.
#[must_use]
pub fn referrals_message(request: ReferralsRequest) -> IpcMessage
{
    let (verb, argument, signal) = match request
    {
        ReferralsRequest::Next { after } => (REFERRAL_NEXT, after, None),
        ReferralsRequest::Refuse { ticket } => (REFERRAL_REFUSE, ticket, None),
        ReferralsRequest::Watch { signal } => (REFERRAL_WATCH, 0, Some(signal)),
    };
    let mut msg = IpcMessage::builder(REFERRALS)
        .word(0, verb)
        .word(1, argument)
        .build();
    if let Some(signal) = signal
    {
        msg.replace_caps(&[signal]);
    }
    msg
}

/// A [`TICKET`] request, as [`decode_ticket`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TicketRequest
{
    /// The ticket.
    pub ticket: u64,
    /// The launcher's signal, the request's cap[0], when it carries one.
    pub signal: Option<u64>,
}

/// Read a [`TICKET`] request the gate admitted: its one word and at most
/// one cap, which the gate checked, are every request.
#[must_use]
pub fn decode_ticket(admitted: &Admitted<'_, ViewOp>) -> TicketRequest
{
    TicketRequest {
        ticket: admitted.word(0),
        signal: admitted.caps().first().copied(),
    }
}

/// The message of the [`TICKET`] request `request`: [`decode_ticket`]
/// reads it back as `request`.
#[must_use]
pub fn ticket_message(request: TicketRequest) -> IpcMessage
{
    let mut msg = IpcMessage::builder(TICKET).word(0, request.ticket).build();
    if let Some(signal) = request.signal
    {
        msg.replace_caps(&[signal]);
    }
    msg
}

/// The `PENDING` reply of a [`LAUNCH_VIEW`] referred under `ticket`.
#[must_use]
pub fn pending_reply(ticket: u64) -> IpcMessage
{
    IpcMessage::builder(viewd_errors::PENDING)
        .word(0, ticket)
        .build()
}

/// The ticket of a [`LAUNCH_VIEW`] reply [`pending_reply`] builds:
/// `PENDING`, one word, a ticket other than zero, and no cap; `None` for
/// any other reply.
#[must_use]
pub fn pending_ticket(reply: &IpcMessage) -> Option<u64>
{
    let ticket = reply.word(0);
    (reply.label == viewd_errors::PENDING
        && reply.word_count() == 1
        && reply.caps().is_empty()
        && ticket != 0)
        .then_some(ticket)
}

/// A referral, as a [`REFERRAL_NEXT`] reply carries it: its ticket, the
/// entries referred at each access, as `REFERRED_*` bits, and the launched
/// child's app and entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReferralAnswer<'a>
{
    /// The ticket, never zero.
    pub ticket: u64,
    /// The entries referred read-write.
    pub read_write: u64,
    /// The entries referred read-only, none of them in [`Self::read_write`].
    pub read_only: u64,
    /// The child's app's identifier.
    pub identifier: &'a [u8],
    /// The child's entry's name.
    pub entry: &'a [u8],
}

impl<'a> ReferralAnswer<'a>
{
    /// Whether the answer is one a reply carries: a ticket other than zero,
    /// masks of [`REFERRED_ALL`] bits that share none and are not both
    /// empty, an identifier of 1 to `CREATE_APP_IDENTIFIER_MAX` bytes and an
    /// entry name of 1 to `CREATE_APP_ENTRY_MAX`.
    #[must_use]
    pub fn is_valid(&self) -> bool
    {
        let held = self.read_write | self.read_only;
        self.ticket != 0
            && held != 0
            && held & !REFERRED_ALL == 0
            && self.read_write & self.read_only == 0
            && !self.identifier.is_empty()
            && self.identifier.len() <= CREATE_APP_IDENTIFIER_MAX
            && !self.entry.is_empty()
            && self.entry.len() <= CREATE_APP_ENTRY_MAX
    }

    /// The `SUCCESS` reply carrying the answer: `data[0]` the ticket,
    /// `data[1]` and `data[2]` the read-write and read-only masks, then the
    /// identifier's and the entry's name blocks, and no cap; `None` for an
    /// answer that is not valid ([`Self::is_valid`]).
    #[must_use]
    #[expect(
        clippy::large_stack_frames,
        reason = "the builder's moves between its steps hold several copies of the message (568 B \
                  each) at once; on the view service's request thread's stack or a host test's"
    )]
    pub fn reply(&self) -> Option<IpcMessage>
    {
        if !self.is_valid()
        {
            return None;
        }
        let at = 4usize.saturating_add(self.identifier.len().div_ceil(8));
        Some(
            IpcMessage::builder(viewd_errors::SUCCESS)
                .word(0, self.ticket)
                .word(1, self.read_write)
                .word(2, self.read_only)
                .word(3, self.identifier.len() as u64)
                .bytes(4, self.identifier)
                .word(at, self.entry.len() as u64)
                .bytes(at.saturating_add(1), self.entry)
                .build(),
        )
    }

    /// The answer a [`REFERRAL_NEXT`] reply carries: `SUCCESS`, laid out as
    /// [`Self::reply`] builds it, names zero-padded, nothing after the
    /// entry's block, and no cap; `None` for any other reply.
    #[must_use]
    pub fn from_reply(reply: &'a IpcMessage) -> Option<Self>
    {
        if reply.label != viewd_errors::SUCCESS || !reply.caps().is_empty()
        {
            return None;
        }
        let (identifier, entry) = crate::procmgr_labels::entry_names(reply, 3)?;
        let entry_at = 4usize.saturating_add(identifier.len().div_ceil(8));
        let end = entry_at
            .saturating_add(1)
            .saturating_add(entry.len().div_ceil(8));
        let answer = Self {
            ticket: reply.word(0),
            read_write: reply.word(1),
            read_only: reply.word(2),
            identifier,
            entry,
        };
        (answer.is_valid()
            && reply.word_count() == end
            && padding_is_zero(reply, 3, identifier.len())
            && padding_is_zero(reply, entry_at, entry.len()))
        .then_some(answer)
    }
}

/// Whether the name block of `len` bytes at word `at` of `msg` is zero
/// from the end of the name to the end of its last word.
fn padding_is_zero(msg: &IpcMessage, at: usize, len: usize) -> bool
{
    let first = at.saturating_add(1);
    let start = first.saturating_mul(8).saturating_add(len);
    let end = first.saturating_add(len.div_ceil(8)).saturating_mul(8);
    msg.data_bytes()
        .get(start..end)
        .is_some_and(|padding| padding.iter().all(|&b| b == 0))
}

#[cfg(kani)]
mod proofs
{
    //! The contract of the view service's gate and decoders
    //! (`crate::property::viewd::viewd_requests_hold`), of its replies' readers
    //! (`crate::property::viewd::viewd_replies_hold`,
    //! `crate::property::viewd::viewd_referral_replies_hold`) and of a `RESOLVE_COMMAND`'s
    //! round trip (`crate::property::viewd::viewd_resolve_round_trip_holds`), each
    //! on every input up to the bounds its harness states. An `INIT`'s round
    //! trip (`crate::property::viewd::viewd_init_round_trip_holds`) and a
    //! `RESOLVE_APP`'s (`crate::property::viewd::viewd_resolve_app_round_trip_holds`)
    //! lie outside them: a harness of two one-word set paths, or of an
    //! identifier of up to two words and an entry name of one byte, passes
    //! the 12 GiB memory limit. The in-place harness proves every `INIT` and
    //! `RESOLVE_APP` the decoders read, and the properties' fuzz target and
    //! the host tests check the round trips. A `ReferralAnswer`'s round trip
    //! (`crate::property::viewd::viewd_referral_answer_round_trip_holds`) lies
    //! outside them too: a harness of names of up to one word passes the
    //! memory limit, and one of fixed names over any ticket and masks takes
    //! 10 GiB and five minutes. The referral replies' harness proves every
    //! reply of up to seven words that `ReferralAnswer::from_reply` reads,
    //! and the fuzz target and the host tests check the round trip.
    //!
    //! The gate's decision on the whole table is
    //! `crate::property::request_gate_holds`'s; the decoders are proven on
    //! tables of its rows, whose gates search fewer rows, as
    //! `crate::property::viewd::viewd_requests_hold_on` states: the namespace and
    //! session rows, one table for each job row or pair of rows, and the
    //! adopt and volume rows, and the `NAMED_CAPS` row, each proof checking
    //! the reading of its own table's requests alone.

    use super::{BadgeLayout, ROWS, Table, ViewOp};
    use crate::property;

    /// The rows of [`super::TABLE`] before its job rows: the namespace rows,
    /// `INIT`, `RESOLVE_COMMAND` and `RESOLVE_APP`.
    const NODE_AND_SESSION: Table<ViewOp, BadgeLayout> = Table::new(ROWS.split_at(JOB_ROWS).0);

    /// The `JOB_BADGE` row of [`super::TABLE`].
    const JOB_BADGES: Table<ViewOp, BadgeLayout> =
        Table::new(ROWS.split_at(JOB_ROWS).1.split_at(1).0);

    /// The `LAUNCH_VIEW` row of [`super::TABLE`].
    const LAUNCHES: Table<ViewOp, BadgeLayout> =
        Table::new(ROWS.split_at(JOB_ROWS + 1).1.split_at(1).0);

    /// The adopt row of [`super::TABLE`]: `ADOPT_LEADER`.
    const ADOPT: Table<ViewOp, BadgeLayout> = Table::new(ROWS.split_at(ADOPT_ROW).1.split_at(1).0);

    /// The referral rows of [`super::TABLE`]: `REFERRALS` and `TICKET`.
    const REFERRAL: Table<ViewOp, BadgeLayout> =
        Table::new(ROWS.split_at(REFERRAL_ROWS).1.split_at(2).0);

    /// The volume rows of [`super::TABLE`]: `VOLUME_PLACER` and
    /// `ADD_VOLUME`.
    const VOLUMES: Table<ViewOp, BadgeLayout> =
        Table::new(ROWS.split_at(VOLUME_ROWS).1.split_at(2).0);

    /// The `INHERIT_VIEW` row of [`super::TABLE`].
    const INHERITS: Table<ViewOp, BadgeLayout> =
        Table::new(ROWS.split_at(INHERIT_ROW).1.split_at(1).0);

    /// The job badge's resolve rows of [`super::TABLE`]: `RESOLVE_COMMAND`
    /// and `RESOLVE_APP`.
    const JOB_RESOLVES: Table<ViewOp, BadgeLayout> =
        Table::new(ROWS.split_at(JOB_RESOLVE_ROWS).1.split_at(2).0);

    /// The named-round rows of [`super::TABLE`], its last two:
    /// `NAMED_CAPS` and `SPACES`.
    const NAMED: Table<ViewOp, BadgeLayout> = Table::new(ROWS.split_at(NAMED_ROW).1);

    /// The index of [`super::TABLE`]'s first job row.
    const JOB_ROWS: usize = 7;
    const _: () = assert!(ROWS[JOB_ROWS].opcode == super::JOB_BADGE);
    const _: () = assert!(ROWS[JOB_ROWS + 1].opcode == super::LAUNCH_VIEW);
    const _: () = assert!(JOB_ROWS + 2 == ADOPT_ROW);

    /// The index of [`super::TABLE`]'s `ADOPT_LEADER` row.
    const ADOPT_ROW: usize = 9;
    const _: () = assert!(ROWS[ADOPT_ROW].opcode == super::ADOPT_LEADER);

    /// The index of [`super::TABLE`]'s `REFERRALS` row; the `TICKET` row
    /// follows it.
    const REFERRAL_ROWS: usize = ADOPT_ROW + 1;
    const _: () = assert!(ROWS[REFERRAL_ROWS].opcode == super::REFERRALS);
    const _: () = assert!(ROWS[REFERRAL_ROWS + 1].opcode == super::TICKET);

    /// The index of [`super::TABLE`]'s `VOLUME_PLACER` row; the
    /// `ADD_VOLUME` row follows it.
    const VOLUME_ROWS: usize = REFERRAL_ROWS + 2;
    const _: () = assert!(ROWS[VOLUME_ROWS].opcode == super::VOLUME_PLACER);
    const _: () = assert!(ROWS[VOLUME_ROWS + 1].opcode == super::ADD_VOLUME);

    /// The index of [`super::TABLE`]'s `INHERIT_VIEW` row.
    const INHERIT_ROW: usize = VOLUME_ROWS + 2;
    const _: () = assert!(ROWS[INHERIT_ROW].opcode == super::INHERIT_VIEW);

    /// The index of [`super::TABLE`]'s job badge `RESOLVE_COMMAND` row; its
    /// `RESOLVE_APP` row follows it.
    const JOB_RESOLVE_ROWS: usize = INHERIT_ROW + 1;
    const _: () = assert!(
        ROWS[JOB_RESOLVE_ROWS].opcode == super::RESOLVE_COMMAND
            && ROWS[JOB_RESOLVE_ROWS].kind.code() == super::JOB.code()
    );
    const _: () = assert!(
        ROWS[JOB_RESOLVE_ROWS + 1].opcode == super::RESOLVE_APP
            && ROWS[JOB_RESOLVE_ROWS + 1].kind.code() == super::JOB.code()
    );

    /// The index of [`super::TABLE`]'s `NAMED_CAPS` row, before its last,
    /// `SPACES`.
    const NAMED_ROW: usize = JOB_RESOLVE_ROWS + 2;
    const _: () = assert!(ROWS[NAMED_ROW].opcode == super::NAMED_CAPS);
    const _: () = assert!(ROWS[NAMED_ROW + 1].opcode == super::SPACES);
    const _: () = assert!(ROWS.len() == NAMED_ROW + 2);

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by [`super::TABLE`]'s first check that fails, its badge
    /// decoded at its bits, its capabilities deleted when it is refused, and
    /// its reply the refusal's (`property::request_gate_holds`). The longest
    /// loop is the byte compare of the admitted request's 6 data words with
    /// the message's, 48 bytes, so an unwind bound of 50 covers it and the
    /// search of the 19 rows and the walks of the capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// Any request of up to eight words, on any label and badge, that
    /// [`NODE_AND_SESSION`] admits, as [`super::TABLE`] does
    /// (`property::viewd::viewd_requests_hold_on`), is read in place or refused with
    /// `INVALID_ARGUMENT`: eight words reach an `INIT` of three one-word set
    /// paths, a name of up to 56 bytes, a `RESOLVE_APP` of one-word names, by
    /// an entry's name or an executable's path, and every refusal. The longest loop is the harness's fill of the 8 words,
    /// longer than the search of the 7 rows, so an unwind bound of 9 covers
    /// it.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_request_is_decided_and_read_in_place()
    {
        let msg = property::any_message::<8>();
        property::viewd::viewd_requests_hold_on(
            &NODE_AND_SESSION,
            &msg,
            kani::any(),
            property::viewd::VIEW_READS_SESSION,
        );
    }

    /// Any `INIT` of up to thirteen words on sessiond's badge that sets
    /// [`super::VIEW_GRANTS`] or [`super::VIEW_MACHINE_GRANTS`] and names no
    /// set, with any other flags and caps, is read in place or refused with
    /// `INVALID_ARGUMENT` (`property::viewd::viewd_requests_hold_on`): thirteen
    /// words reach the profile's name block of up to
    /// two words and either digest's eight words, a block or a digest past the
    /// words, and a word after the digest of a one-word name, which the
    /// eight-word harness above cannot. The second digest of a request that
    /// sets both flags lies past the words, which reaches its refusal; its
    /// read is the first's, at the next word. The longest loop is the
    /// harness's fill of the 13 words, so an unwind bound of 14 covers it.
    #[kani::proof]
    #[kani::unwind(14)]
    fn every_grants_init_is_read_in_place()
    {
        let mut words: [u64; 13] = kani::any();
        words[0] |= if kani::any()
        {
            super::VIEW_GRANTS
        }
        else
        {
            super::VIEW_MACHINE_GRANTS
        };
        words[1] = 0;
        let len: usize = kani::any();
        kani::assume((2..=13).contains(&len));
        let caps: [u64; crate::MSG_CAP_SLOTS_MAX] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= crate::MSG_CAP_SLOTS_MAX);
        let msg = property::message(super::INIT, &caps[..count], &words[..len]);
        property::viewd::viewd_requests_hold_on(
            &NODE_AND_SESSION,
            &msg,
            super::SESSIOND_BADGE,
            property::viewd::VIEW_READS_SESSION,
        );
    }

    /// Any request of up to eight words, on any label and badge, that
    /// [`JOB_BADGES`] admits, as [`super::TABLE`] does, is read in place or
    /// refused with `INVALID_ARGUMENT`: eight words reach a count and three
    /// one-word paths, a path past its count, and every refusal. The longest
    /// loop is the paths' walk of up to `PATHS_MAX` (9) paths, longer than
    /// the harness's fill of the 8 words, so an unwind bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_job_request_is_read_in_place()
    {
        let msg = property::any_message::<8>();
        property::viewd::viewd_requests_hold_on(
            &JOB_BADGES,
            &msg,
            kani::any(),
            property::viewd::VIEW_READS_JOB_BADGE,
        );
    }

    /// Any request of up to eight words, on any label and badge, that
    /// [`LAUNCHES`] admits, as [`super::TABLE`] does, is read in place or
    /// refused with `INVALID_ARGUMENT`: eight words reach a count and two
    /// one-word paths with a working directory, a path past its count, and
    /// every refusal. The longest loop is the paths' walk of up to
    /// `PATHS_MAX` (9) paths, longer than the harness's fill of the 8 words,
    /// so an unwind bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_launch_request_is_read_in_place()
    {
        let msg = property::any_message::<8>();
        property::viewd::viewd_requests_hold_on(
            &LAUNCHES,
            &msg,
            kani::any(),
            property::viewd::VIEW_READS_LAUNCH,
        );
    }

    /// Any request of up to eight words, on any label and badge, that
    /// [`ADOPT`] admits, as [`super::TABLE`] does, is read in place or
    /// refused with `INVALID_ARGUMENT`: eight words reach an instance of up
    /// to 56 bytes and every refusal. The longest loop is the harness's fill
    /// of the 8 words, so an unwind bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_adopt_request_is_read_in_place()
    {
        let msg = property::any_message::<8>();
        property::viewd::viewd_requests_hold_on(
            &ADOPT,
            &msg,
            kani::any(),
            property::viewd::VIEW_READS_ADOPT,
        );
    }

    /// Any request of up to two words, on any label and badge, that
    /// [`REFERRAL`] admits, as [`super::TABLE`] does, is read in place or
    /// refused with `INVALID_ARGUMENT`: two words are the most either row
    /// admits, so they reach every verb, argument and cap count. The longest
    /// loop is the gate's deletion of a refused request's up to
    /// `MSG_CAP_SLOTS_MAX` (4) caps, so an unwind bound of 5 covers it, the
    /// harness's fill of the 2 words and the search of the 2 rows.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_referral_request_is_read_in_place()
    {
        let msg = property::any_message::<2>();
        property::viewd::viewd_requests_hold_on(
            &REFERRAL,
            &msg,
            kani::any(),
            property::viewd::VIEW_READS_REFERRALS,
        );
    }

    /// Any request of up to nine words, on any label and badge, that
    /// [`VOLUMES`] admits, as [`super::TABLE`] does, is read in place or
    /// refused with `INVALID_ARGUMENT`: nine words are the most
    /// `ADD_VOLUME` admits, a name of up to `VOLUME_NAME_MAX` (64) bytes, so
    /// they reach every name, its padding, a word past it, and the placer's
    /// empty request. The longest loop is the harness's fill of the 9 words,
    /// longer than a block's padding check and the search of the 2 rows, so
    /// an unwind bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_volume_request_is_read_in_place()
    {
        let msg = property::any_message::<9>();
        property::viewd::viewd_requests_hold_on(
            &VOLUMES,
            &msg,
            kani::any(),
            property::viewd::VIEW_READS_VOLUMES,
        );
    }

    /// Any request of up to eight words, on any label and badge, that
    /// [`INHERITS`] admits, as [`super::TABLE`] does, is read in place or
    /// refused with `INVALID_ARGUMENT`: eight words reach a working
    /// directory of up to 48 bytes and every refusal. The longest loop is the
    /// harness's fill of the 8 words, so an unwind bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_inherit_request_is_read_in_place()
    {
        let msg = property::any_message::<8>();
        property::viewd::viewd_requests_hold_on(
            &INHERITS,
            &msg,
            kani::any(),
            property::viewd::VIEW_READS_INHERIT,
        );
    }

    /// Any request of up to eight words, on any label and badge, that
    /// [`JOB_RESOLVES`] admits, as [`super::TABLE`] does, is read in place or
    /// refused with `INVALID_ARGUMENT`: eight words reach a name of up to 56
    /// bytes, a `RESOLVE_APP` of one-word names, by an entry's name or an
    /// executable's path, and every refusal. The longest loop is the
    /// harness's fill of the 8 words, longer than the search of the 2 rows,
    /// so an unwind bound of 9 covers it.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_job_resolve_is_read_in_place()
    {
        let msg = property::any_message::<8>();
        property::viewd::viewd_requests_hold_on(
            &JOB_RESOLVES,
            &msg,
            kani::any(),
            property::viewd::VIEW_READS_JOB_RESOLVE,
        );
    }

    /// Any request of up to three words, on any label and badge, that
    /// [`NAMED`] admits, as [`super::TABLE`] does, is read in place or
    /// refused with `INVALID_ARGUMENT`: three words reach the length word and
    /// 16 bytes of names, so up to four caps each named, a name repeated, and
    /// every refusal, `NAMED_CAPS` and `SPACES` alike, which
    /// `decode_named_caps` and `decode_spaces` read the one way. The longest
    /// loop is the walk of the names' 16 bytes, longer than the length word's
    /// 8 and the search of the two rows, so an unwind bound of 18 covers it.
    #[kani::proof]
    #[kani::unwind(18)]
    fn every_named_caps_request_is_read_in_place()
    {
        let msg = property::any_message::<3>();
        property::viewd::viewd_requests_hold_on(
            &NAMED,
            &msg,
            kani::any(),
            property::viewd::VIEW_READS_NAMED,
        );
    }

    /// Any `RESOLVE_COMMAND` name of up to 17 bytes is built exactly when it
    /// is not empty, and read back as it was built: three words, so a longer
    /// name repeats the two-word case. The longest loop is the builder's walk
    /// of the name's up to 3 words or the comparison of a word's 8 bytes, so
    /// an unwind bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_resolve_is_read_back_as_it_was_built()
    {
        let name: [u8; 17] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= name.len());
        property::viewd::viewd_resolve_round_trip_holds(&name[..len]);
    }

    /// Every reply of up to 21 words labelled `SUCCESS` that a
    /// `ResolveAnswer` reads is read in place: 21 words reach the flags, the
    /// pin, the hash and one-word names, and every refusal of either name
    /// block or its padding. That the reply read is the one built is checked
    /// by the property's fuzz target and the host tests, past the memory
    /// limit here. The longest loop is the harness's fill of the 21 words, so
    /// an unwind bound of 22 covers it.
    #[kani::proof]
    #[kani::unwind(22)]
    fn every_resolve_answer_is_read_in_place()
    {
        let mut reply = property::any_message::<21>();
        reply.label = crate::viewd_errors::SUCCESS;
        property::viewd::viewd_resolve_answer_in_place_holds(&reply);
    }

    /// Any reply of up to eight words that an answer reads is the reply of
    /// the answer it reads: eight words reach an `INIT` answer and the
    /// refusal of every shorter `RESOLVE_COMMAND` answer. The longest loop is
    /// the harness's fill of the 8 words, so an unwind bound of 9 covers it.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_reply_is_read_exactly()
    {
        property::viewd::viewd_replies_hold(&property::any_message::<8>());
    }

    /// Any reply of up to seven words that a `ReferralAnswer` or
    /// `pending_ticket` reads is the reply of the answer or the ticket it
    /// reads: seven words reach a referral answer of one-word names and the
    /// pending reply. The longest loops are the harness's fill of the 7
    /// words and the builder's of a name word's 8 bytes, so an unwind bound
    /// of 10 covers them.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_referral_reply_is_read_exactly()
    {
        property::viewd::viewd_referral_replies_hold(&property::any_message::<7>());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::gate::Refusal;

    fn admit(msg: &IpcMessage, badge: u64) -> Result<ViewOp, Refusal>
    {
        let msg = IpcMessage { badge, ..*msg };
        crate::gate::gate_with(&TABLE, &msg, |_| {})
            .map(|admitted| admitted.op())
            .map_err(|refused| refused.refusal())
    }

    fn node_badge() -> u64
    {
        // Node 3 at every namespace right, as namespace_protocol::pack lays it.
        3 | (0xFF << 40)
    }

    // Defect caught: a namespace request served on the request endpoint, or a
    // request-endpoint label served on a node cap: either reaches a handler
    // that reads its words and caps as another operation's.
    #[test]
    fn each_endpoint_refuses_the_others_labels_by_kind()
    {
        let walk = IpcMessage::builder(ns_labels::NS_LOOKUP | (3 << 16))
            .word(0, 0xFFFF)
            .bytes(1, b"abc")
            .build();
        assert_eq!(admit(&walk, node_badge()), Ok(ViewOp::Lookup));
        assert_eq!(admit(&walk, SESSIOND_BADGE), Err(Refusal::WrongKind));
        assert_eq!(admit(&walk, RESOLVER_BADGE), Err(Refusal::WrongKind));
        let init = init_message(&InitRequest::new(0, &[], [5, 6], None, None, None).unwrap());
        assert_eq!(admit(&init, SESSIOND_BADGE), Ok(ViewOp::Init));
        assert_eq!(admit(&init, node_badge()), Err(Refusal::WrongKind));
        assert_eq!(admit(&init, RESOLVER_BADGE), Err(Refusal::WrongKind));
        let resolve = resolve_message(b"hello").unwrap();
        assert_eq!(admit(&resolve, RESOLVER_BADGE), Ok(ViewOp::Resolve));
        assert_eq!(admit(&resolve, node_badge()), Err(Refusal::WrongKind));
        assert_eq!(admit(&resolve, SESSIOND_BADGE), Err(Refusal::WrongKind));
        let resolve_app = resolve_app_message(b"a.b", b"c").unwrap();
        assert_eq!(admit(&resolve_app, RESOLVER_BADGE), Ok(ViewOp::ResolveApp));
        assert_eq!(admit(&resolve_app, node_badge()), Err(Refusal::WrongKind));
        assert_eq!(admit(&resolve_app, SESSIOND_BADGE), Err(Refusal::WrongKind));
        assert_eq!(
            admit(&resolve_app, VOLUME_PLACER_BADGE),
            Err(Refusal::WrongKind)
        );
        let inherit = inherit_view_message(None, 9).unwrap();
        let job = crate::badge::Badge::with_identity_bits(JOB, JOB_RIGHT_LAUNCH, 7).raw();
        assert_eq!(admit(&inherit, job), Ok(ViewOp::InheritView));
        assert_eq!(admit(&inherit, node_badge()), Err(Refusal::WrongKind));
        assert_eq!(admit(&inherit, SESSIOND_BADGE), Err(Refusal::WrongKind));
        assert_eq!(admit(&inherit, RESOLVER_BADGE), Err(Refusal::WrongKind));
        for op in ROWS.map(|row| row.op)
        {
            let walk = matches!(
                op,
                ViewOp::Lookup | ViewOp::Stat | ViewOp::Readdir | ViewOp::Forward
            );
            let job = matches!(
                op,
                ViewOp::LaunchView
                    | ViewOp::InheritView
                    | ViewOp::Ticket
                    | ViewOp::ResolveInJob
                    | ViewOp::ResolveAppInJob
            );
            assert_eq!(op.served_on(Endpoint::Namespace), walk, "{op:?}");
            assert_eq!(op.served_on(Endpoint::Request), !walk, "{op:?}");
            assert_eq!(op.served_on(Endpoint::Jobs), job, "{op:?}");
        }
    }

    /// `msg`'s decode on `badge`, when the gate admits it, with what `read`
    /// makes of a request read: the request borrows the admitted message.
    fn decode<T>(
        msg: &IpcMessage,
        badge: u64,
        read: impl FnOnce(InitRequest<'_>) -> T,
    ) -> Option<Result<T, u64>>
    {
        let msg = IpcMessage { badge, ..*msg };
        let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).ok()?;
        Some(decode_init(&admitted).map(read))
    }

    /// The charge handles every INIT of the tests carries.
    const CHARGES: [u64; 2] = [5, 6];

    // Defect caught: an INIT whose decode loses a set, reorders the sets,
    // drops a charge handle, the owner root, or the statement's handle,
    // takes the handle for the owner root, or reads a flag it does not
    // define.
    #[test]
    fn an_init_reads_back_as_built()
    {
        let sets: [&[u8]; 3] = [
            b"/system/config/apps.set",
            b"/system/tests/apps/fixtures.set",
            b"/system/tests/apps/composition.set",
        ];
        let machine = 43;
        let digest: [u8; 8 * GRANTS_DIGEST_WORDS] = core::array::from_fn(|i| i as u8);
        let ceiling: [u8; 8 * GRANTS_DIGEST_WORDS] = core::array::from_fn(|i| !(i as u8));
        let grants = Grants {
            profile: &[b'p'; PROFILE_NAME_MAX],
            image: Some(&digest),
            ceiling: None,
        };
        let machine_grants = Grants {
            image: None,
            ceiling: Some(&ceiling),
            ..grants
        };
        let both = Grants {
            ceiling: Some(&ceiling),
            ..grants
        };
        let long_sets: [&[u8]; SETS_MAX] = [&[b'/'; SET_PATH_MAX]; SETS_MAX];
        for (flags, owner, machine, grants) in [
            (0, Some(41), None, None),
            (VIEW_OWNER_IN_MEMORY, None, None, None),
            (VIEW_MACHINE_SET, None, Some(machine), None),
            (VIEW_MACHINE_SET, Some(41), Some(machine), None),
            (
                VIEW_MACHINE_SET | VIEW_OWNER_IN_MEMORY,
                None,
                Some(machine),
                None,
            ),
            (VIEW_GRANTS, None, None, Some(grants)),
            (
                VIEW_GRANTS | VIEW_MACHINE_SET,
                Some(41),
                Some(machine),
                Some(grants),
            ),
            (
                VIEW_MACHINE_GRANTS | VIEW_MACHINE_SET,
                None,
                Some(machine),
                Some(machine_grants),
            ),
            (
                VIEW_GRANTS | VIEW_MACHINE_GRANTS | VIEW_MACHINE_SET,
                Some(41),
                Some(machine),
                Some(both),
            ),
        ]
        {
            let request = InitRequest::new(flags, &sets, CHARGES, owner, machine, grants).unwrap();
            let read = decode(&init_message(&request), SESSIOND_BADGE, |read| {
                read == request
                    && read.sets().eq(sets.iter().copied())
                    && read.charges == CHARGES
                    && read.owner_root == owner
                    && read.machine == machine
                    && read.grants == grants
            });
            assert_eq!(read, Some(Ok(true)));
        }
        // Every block at its longest fills the message's words exactly.
        let flags = VIEW_GRANTS | VIEW_MACHINE_GRANTS | VIEW_MACHINE_SET;
        let request = InitRequest::new(
            flags,
            &long_sets,
            CHARGES,
            Some(41),
            Some(machine),
            Some(both),
        )
        .unwrap();
        let built = init_message(&request);
        assert_eq!(built.word_count(), INIT_MAX_WORDS);
        assert_eq!(INIT_MAX_WORDS, crate::MSG_DATA_WORDS_MAX - 1);
        let read = decode(&built, SESSIOND_BADGE, |read| {
            read == request && read.sets().eq(long_sets.iter().copied())
        });
        assert_eq!(read, Some(Ok(true)));
    }

    /// `msg`'s `NAMED_CAPS` decode on sessiond's badge, when the gate admits
    /// it: whether the names and caps read are `pairs`, in order.
    fn decode_named(msg: &IpcMessage, pairs: &[(&[u8], u64)]) -> Option<Result<bool, u64>>
    {
        let msg = IpcMessage {
            badge: SESSIOND_BADGE,
            ..*msg
        };
        let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).ok()?;
        Some(decode_named_caps(&admitted).map(|window| window.entries().eq(pairs.iter().copied())))
    }

    // Defect caught: a NAMED_CAPS whose decode loses a cap or a name, pairs a
    // name with another cap, or is admitted from a sender other than sessiond.
    #[test]
    fn named_caps_read_back_as_built()
    {
        let names: [&[u8]; 4] = [b"pwrmgr.deny", b"logd.query", b"logd.control", b"a.b"];
        let caps = [21, 22, 23, 24];
        for count in 1..=names.len()
        {
            let msg = named_caps_message(&names[..count], &caps[..count]).unwrap();
            assert_eq!(admit(&msg, SESSIOND_BADGE), Ok(ViewOp::NamedCaps));
            assert_eq!(admit(&msg, RESOLVER_BADGE), Err(Refusal::WrongKind));
            assert_eq!(admit(&msg, node_badge()), Err(Refusal::WrongKind));
            let pairs: [(&[u8], u64); 4] = core::array::from_fn(|i| (names[i], caps[i]));
            assert_eq!(decode_named(&msg, &pairs[..count]), Some(Ok(true)));
        }
        assert!(named_caps_message(&[], &[]).is_none());
        assert!(named_caps_message(&[b"a.b"], &[0]).is_none());
        assert!(named_caps_message(&[b"a b"], &[1]).is_none());
        assert!(named_caps_message(&[b"a.b"], &[1, 2]).is_none());
    }

    // Defect caught: a NAMED_CAPS taken with no cap, a cap of 0, a name
    // repeated within it, a name for a cap it does not carry, a cap it names
    // nothing for, or a padding byte that is not zero.
    #[test]
    fn an_ill_formed_named_caps_is_refused()
    {
        let invalid = Some(Err(viewd_errors::INVALID_ARGUMENT));
        let no_cap = IpcMessage::builder(NAMED_CAPS).words(0, &[1, 0x61]).build();
        assert_eq!(admit(&no_cap, SESSIOND_BADGE), Err(Refusal::CapCount));
        let mut zero = named_caps_message(&[b"a.b"], &[7]).unwrap();
        zero.replace_caps(&[0]);
        assert_eq!(decode_named(&zero, &[]), invalid);
        let twice = named_caps_message(&[b"a.b", b"a.b"], &[7, 8]).unwrap();
        assert_eq!(decode_named(&twice, &[]), invalid);
        let mut fewer = named_caps_message(&[b"a.b", b"c.d"], &[7, 8]).unwrap();
        fewer.replace_caps(&[7]);
        assert_eq!(decode_named(&fewer, &[]), invalid);
        let mut more = named_caps_message(&[b"a.b"], &[7]).unwrap();
        more.replace_caps(&[7, 8]);
        assert_eq!(decode_named(&more, &[]), invalid);
        let one = named_caps_message(&[b"a.b"], &[7]).unwrap();
        let mut padded = one.words().to_vec();
        if let Some(last) = padded.last_mut()
        {
            *last |= 1 << 56;
        }
        let mut padded = IpcMessage::builder(NAMED_CAPS).words(0, &padded).build();
        padded.replace_caps(&[7]);
        assert_eq!(decode_named(&padded, &[]), invalid);
        assert_eq!(decode_named(&one, &[(b"a.b", 7)]), Some(Ok(true)));
    }

    /// An INIT of `words` carrying `caps`.
    fn init_with(words: &[u64], caps: &[u64]) -> IpcMessage
    {
        let mut msg = IpcMessage::builder(INIT).words(0, words).build();
        msg.replace_caps(caps);
        msg
    }

    // Defect caught: an INIT with an unknown flag, too many sets, a block
    // past its words, a padding byte that is not zero, a word after the last
    // block, a charge handle missing, or an owner root beside in-memory owner
    // storage taken as a view.
    #[test]
    fn an_ill_formed_init_is_refused()
    {
        let invalid = Some(Err(viewd_errors::INVALID_ARGUMENT));
        let decode = |msg: &IpcMessage| decode(msg, SESSIOND_BADGE, |_| ());
        assert_eq!(decode(&init_with(&[1 << 7, 0], &CHARGES)), invalid);
        assert_eq!(
            decode(&init_with(&[0, SETS_MAX as u64 + 1], &CHARGES)),
            invalid
        );
        let short = [0, 1, 9, u64::from_le_bytes(*b"/system/")];
        assert_eq!(decode(&init_with(&short, &CHARGES)), invalid);
        assert_eq!(
            decode(&init_with(&[0, 1, SET_PATH_MAX as u64 + 1], &CHARGES)),
            invalid
        );
        let request = InitRequest::new(0, &[b"/a.set"], CHARGES, None, None, None).unwrap();
        let built = init_message(&request);
        assert_eq!(decode(&built), Some(Ok(())));
        let mut trailing = built.words().to_vec();
        trailing.push(0);
        assert_eq!(decode(&init_with(&trailing, &CHARGES)), invalid);
        let mut padded = built.words().to_vec();
        padded[3] |= 1 << 56;
        assert_eq!(decode(&init_with(&padded, &CHARGES)), invalid);
        // One cap is no INIT: the gate refuses it by its count.
        assert_eq!(decode(&init_with(built.words(), &[5])), None);
        let in_memory = [VIEW_OWNER_IN_MEMORY, 0];
        assert_eq!(decode(&init_with(&in_memory, &CHARGES)), Some(Ok(())));
        assert_eq!(decode(&init_with(&in_memory, &[5, 6, 41])), invalid);
        assert!(
            InitRequest::new(VIEW_OWNER_IN_MEMORY, &[], CHARGES, Some(41), None, None).is_none()
        );
        assert!(InitRequest::new(1 << 7, &[], CHARGES, None, None, None).is_none());
        let machine = Some(43);
        assert!(InitRequest::new(VIEW_MACHINE_SET, &[], CHARGES, None, None, None).is_none());
        assert!(InitRequest::new(0, &[], CHARGES, None, machine, None).is_none());
        // The statement's handle is the last cap, and no word comes with it.
        let flagged = [VIEW_MACHINE_SET, 0];
        assert_eq!(decode(&init_with(&flagged, &CHARGES)), invalid);
        assert_eq!(
            decode(&init_with(&[VIEW_MACHINE_SET, 0, 7], &[5, 6, 43])),
            invalid
        );
        assert_eq!(decode(&init_with(&flagged, &[5, 6, 43])), Some(Ok(())));
        assert_eq!(decode(&init_with(&[0, 0], &[5, 6, 41, 43])), invalid);
        assert_eq!(
            decode(&init_with(
                &[VIEW_MACHINE_SET | VIEW_OWNER_IN_MEMORY, 0],
                &[5, 6, 41, 43]
            )),
            invalid
        );
        assert!(InitRequest::new(0, &[b""], CHARGES, None, None, None).is_none());
        assert!(
            InitRequest::new(0, &[&[b'a'; SET_PATH_MAX + 1]], CHARGES, None, None, None).is_none()
        );
        assert!(
            InitRequest::new(
                0,
                &[b"/a.set".as_slice(); SETS_MAX + 1],
                CHARGES,
                None,
                None,
                None
            )
            .is_none()
        );
    }

    // Defect caught: an INIT whose grants come without their profile name or
    // a whole digest, name neither digest, or name the ceiling without the
    // machine set, taken as a view.
    #[test]
    fn an_ill_formed_grants_init_is_refused()
    {
        let invalid = Some(Err(viewd_errors::INVALID_ARGUMENT));
        let decode = |msg: &IpcMessage| decode(msg, SESSIOND_BADGE, |_| ());
        let machine = Some(43);
        // The grants' name block follows the sets', its digests the block.
        let digest = [7u8; 8 * GRANTS_DIGEST_WORDS];
        let grants = |profile| {
            Some(Grants {
                profile,
                image: Some(&digest),
                ceiling: None,
            })
        };
        let ceiling = |image| {
            Some(Grants {
                profile: b"p",
                image,
                ceiling: Some(&digest),
            })
        };
        assert!(InitRequest::new(VIEW_GRANTS, &[], CHARGES, None, None, None).is_none());
        let neither = Some(Grants {
            profile: b"p",
            image: None,
            ceiling: None,
        });
        assert!(InitRequest::new(0, &[], CHARGES, None, None, neither).is_none());
        assert!(InitRequest::new(VIEW_GRANTS, &[], CHARGES, None, None, ceiling(None)).is_none());
        // The ceiling only beside the machine set, and named by its own flag.
        let set_and = |flags| flags | VIEW_MACHINE_SET;
        assert!(
            InitRequest::new(VIEW_MACHINE_GRANTS, &[], CHARGES, None, None, ceiling(None))
                .is_none()
        );
        assert!(InitRequest::new(set_and(0), &[], CHARGES, None, machine, ceiling(None)).is_none());
        assert!(
            InitRequest::new(
                set_and(VIEW_MACHINE_GRANTS),
                &[],
                CHARGES,
                None,
                machine,
                grants(b"p")
            )
            .is_none()
        );
        let request = InitRequest::new(
            set_and(VIEW_MACHINE_GRANTS),
            &[],
            CHARGES,
            None,
            machine,
            ceiling(None),
        )
        .unwrap();
        let built = init_message(&request);
        assert_eq!(decode(&init_with(built.words(), &[5, 6, 43])), Some(Ok(())));
        // Without the machine set's flag and handle, the same words are refused.
        let mut unset = built.words().to_vec();
        unset[0] = VIEW_MACHINE_GRANTS;
        assert_eq!(decode(&init_with(&unset, &CHARGES)), invalid);
        let words = built.words();
        assert_eq!(
            decode(&init_with(&words[..words.len() - 1], &[5, 6, 43])),
            invalid
        );
        assert!(InitRequest::new(0, &[], CHARGES, None, None, grants(b"p")).is_none());
        assert!(InitRequest::new(VIEW_GRANTS, &[], CHARGES, None, None, grants(b"")).is_none());
        let long = [b'p'; PROFILE_NAME_MAX + 1];
        assert!(InitRequest::new(VIEW_GRANTS, &[], CHARGES, None, None, grants(&long)).is_none());
        let request =
            InitRequest::new(VIEW_GRANTS, &[b"/a.set"], CHARGES, None, None, grants(b"p")).unwrap();
        let built = init_message(&request);
        assert_eq!(decode(&built), Some(Ok(())));
        let words = built.words();
        assert_eq!(
            decode(&init_with(&words[..words.len() - 1], &CHARGES)),
            invalid
        );
        let mut trailing = words.to_vec();
        trailing.push(0);
        assert_eq!(decode(&init_with(&trailing, &CHARGES)), invalid);
        assert_eq!(decode(&init_with(&[VIEW_GRANTS, 0], &CHARGES)), invalid);
        let mut long_name = words.to_vec();
        long_name[4] = PROFILE_NAME_MAX as u64 + 1;
        assert_eq!(decode(&init_with(&long_name, &CHARGES)), invalid);
    }

    // Defect caught: a resolve whose name is read at another length, or one
    // with a word after its name taken.
    #[test]
    fn a_resolve_reads_its_name_exactly()
    {
        let name = b"test.seraph.identity:identity";
        let msg = IpcMessage {
            badge: RESOLVER_BADGE,
            ..resolve_message(name).unwrap()
        };
        let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).unwrap();
        assert_eq!(decode_resolve(&admitted), Ok(&name[..]));
        let trailing = IpcMessage::builder(RESOLVE_COMMAND)
            .words(0, msg.words())
            .word(msg.word_count(), 0)
            .build();
        let trailing = IpcMessage {
            badge: RESOLVER_BADGE,
            ..trailing
        };
        let admitted = crate::gate::gate_with(&TABLE, &trailing, |_| {}).unwrap();
        assert_eq!(
            decode_resolve(&admitted),
            Err(viewd_errors::INVALID_ARGUMENT)
        );
        assert!(resolve_message(b"").is_none());
        assert!(resolve_message(&[b'a'; COMMAND_NAME_MAX + 1]).is_none());
        assert!(resolve_message(&[b'a'; COMMAND_NAME_MAX]).is_some());
    }

    // Defect caught: a RESOLVE_APP whose decode swaps or truncates the
    // identifier and the entry, takes a word after the entry, or whose
    // builder takes a name out of range.
    #[test]
    fn a_resolve_app_reads_both_names_exactly()
    {
        let (identifier, entry) = (&b"test.seraph.hidden"[..], &b"secret"[..]);
        let msg = IpcMessage {
            badge: RESOLVER_BADGE,
            ..resolve_app_message(identifier, entry).unwrap()
        };
        let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).unwrap();
        assert_eq!(
            decode_resolve_app(&admitted),
            Ok((identifier, EntryBy::Name(entry)))
        );
        let mut trailing = IpcMessage::builder(RESOLVE_APP)
            .words(0, msg.words())
            .word(msg.word_count(), 0)
            .build();
        trailing.badge = RESOLVER_BADGE;
        let admitted = crate::gate::gate_with(&TABLE, &trailing, |_| {}).unwrap();
        assert_eq!(
            decode_resolve_app(&admitted),
            Err(viewd_errors::INVALID_ARGUMENT)
        );
        assert_eq!(admit(&msg, SESSIOND_BADGE), Err(Refusal::WrongKind));
        assert!(resolve_app_message(b"", entry).is_none());
        assert!(resolve_app_message(identifier, b"").is_none());
        assert!(resolve_app_message(&[b'a'; CREATE_APP_IDENTIFIER_MAX + 1], entry).is_none());
        assert!(resolve_app_message(identifier, &[b'a'; CREATE_APP_ENTRY_MAX + 1]).is_none());
        assert!(
            resolve_app_message(
                &[b'a'; CREATE_APP_IDENTIFIER_MAX],
                &[b'a'; CREATE_APP_ENTRY_MAX]
            )
            .is_some()
        );
    }

    // Defect caught: a RESOLVE_APP by executable read as one by name, or by
    // name as one by executable; a path read at the entry name's bound, or
    // one whose blocks pass the message built; a flag past RESOLVE_BY_EXEC
    // in the length word taken.
    #[test]
    fn a_resolve_by_executable_reads_its_path_exactly()
    {
        let (identifier, exec) = (&b"test.seraph.hidden"[..], &b"bin/hidden"[..]);
        let msg = IpcMessage {
            badge: RESOLVER_BADGE,
            ..resolve_exec_message(identifier, exec).unwrap()
        };
        assert_eq!(msg.word(0), identifier.len() as u64 | RESOLVE_BY_EXEC);
        let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).unwrap();
        assert_eq!(
            decode_resolve_app(&admitted),
            Ok((identifier, EntryBy::Exec(exec)))
        );
        let long = [b'p'; RESOLVE_EXEC_MAX];
        let read = |msg: &IpcMessage| {
            let msg = IpcMessage {
                badge: RESOLVER_BADGE,
                ..*msg
            };
            let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).unwrap();
            decode_resolve_app(&admitted).map(|(_, by)| by == EntryBy::Exec(&long))
        };
        assert_eq!(
            read(&resolve_exec_message(identifier, &long).unwrap()),
            Ok(true)
        );
        assert!(resolve_exec_message(identifier, &[b'p'; RESOLVE_EXEC_MAX + 1]).is_none());
        assert!(resolve_exec_message(identifier, b"").is_none());
        assert!(resolve_exec_message(&[b'a'; CREATE_APP_IDENTIFIER_MAX], &long).is_none());
        let with_head = |msg: &IpcMessage, head: u64| {
            IpcMessage::builder(RESOLVE_APP)
                .words(0, msg.words())
                .word(0, head)
                .build()
        };
        // A path past the entry name's bound, without the flag, is refused.
        let by_name = with_head(
            &resolve_exec_message(identifier, &long).unwrap(),
            identifier.len() as u64,
        );
        assert_eq!(read(&by_name), Err(viewd_errors::INVALID_ARGUMENT));
        let flagged = with_head(&msg, msg.word(0) | (1 << 40));
        assert_eq!(read(&flagged), Err(viewd_errors::INVALID_ARGUMENT));
    }

    // Defect caught: a resolve on a job badge served on the leader's
    // resolver's row, so read in the session view, or a job badge without
    // the right to launch admitted to resolve.
    #[test]
    fn a_job_badge_resolves_on_its_own_rows()
    {
        let launcher = |rights| crate::badge::Badge::with_identity_bits(JOB, rights, 7).raw();
        let resolve = resolve_message(b"hello").unwrap();
        let resolve_app = resolve_app_message(b"a.b", b"c").unwrap();
        let by_exec = resolve_exec_message(b"a.b", b"bin/c").unwrap();
        assert_eq!(
            admit(&resolve, launcher(JOB_RIGHT_LAUNCH)),
            Ok(ViewOp::ResolveInJob)
        );
        for msg in [resolve_app, by_exec]
        {
            assert_eq!(
                admit(&msg, launcher(JOB_RIGHT_LAUNCH)),
                Ok(ViewOp::ResolveAppInJob)
            );
            assert_eq!(admit(&msg, RESOLVER_BADGE), Ok(ViewOp::ResolveApp));
            assert_eq!(
                admit(&msg, launcher(JOB_RIGHT_LEADER)),
                Err(Refusal::MissingRight)
            );
        }
        assert_eq!(
            admit(&resolve, launcher(JOB_RIGHT_LAUNCH.union(JOB_RIGHT_LEADER))),
            Ok(ViewOp::ResolveInJob)
        );
        assert_eq!(
            admit(&resolve, launcher(JOB_RIGHT_LEADER)),
            Err(Refusal::MissingRight)
        );
    }

    // Defect caught: a launch's LAUNCH_ASKS flag lost by the builder or the
    // decoder, read as part of the path count, or a launch built without it
    // read as granting the asks.
    #[test]
    fn a_launchs_asks_flag_reads_back_as_built()
    {
        let paths = Paths::new(&[b"/temp"]).unwrap();
        let job = crate::badge::Badge::with_identity_bits(JOB, JOB_RIGHT_LAUNCH, 7).raw();
        for (asks, cwd) in [(false, None), (true, None), (true, Some(&b"/temp"[..]))]
        {
            let request = LaunchRequest { paths, cwd, asks };
            let msg = IpcMessage {
                badge: job,
                ..request.message(9).unwrap()
            };
            assert_eq!(msg.word(0) & LAUNCH_ASKS != 0, asks);
            let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).unwrap();
            assert_eq!(decode_launch(&admitted), Ok(request));
        }
        let plain = launch_view_message(&paths, None, 9).unwrap();
        assert_eq!(plain.word(0), 1);
    }

    // Defect caught: a resolve answer whose app block a launcher cannot pass
    // to CREATE_FROM_APP as read, whose interpreter's directory is taken for
    // an entry that is not interpreted, or whose name carries bytes in its
    // padding, which the reply read back would not.
    #[test]
    fn a_resolve_answer_reads_back_with_its_caps()
    {
        for interpreted in [false, true]
        {
            let answer = ResolveAnswer {
                interpreted,
                pin: [7; 64],
                seal_hash: [9; 64],
                identifier: b"test.seraph.script",
                entry: b"script",
            };
            let interpreter = interpreted.then_some(12);
            let reply = answer.reply(11, interpreter).unwrap();
            assert_eq!(ResolveAnswer::from_reply(&reply), Some(answer));
            assert_eq!(reply.caps().first(), Some(&11));
            assert!(answer.answers(b"test.seraph.script", b"script"));
            assert!(!answer.answers(b"test.seraph.script", b"hidden"));
            assert!(!answer.answers(b"test.seraph.scrip", b"script"));
            assert!(answer.reply(11, (!interpreted).then_some(12)).is_none());
            let mut block = [0u64; APP_TARGET_MAX_WORDS];
            let count = answer.target().encode(&mut block).unwrap();
            assert_eq!(reply.words().get(1..), block.get(..count));
            // The identifier's 18 bytes end in word 20, at its third byte.
            let mut padded = IpcMessage::builder(viewd_errors::SUCCESS)
                .words(0, reply.words())
                .word(20, reply.word(20) | (0xFF << 40))
                .build();
            padded.replace_caps(reply.caps());
            assert_eq!(ResolveAnswer::from_reply(&padded), None);
        }
        let unknown = IpcMessage::builder(viewd_errors::SUCCESS)
            .word(0, 2)
            .cap(1)
            .build();
        assert_eq!(ResolveAnswer::from_reply(&unknown), None);
    }

    // Defect caught: a JOB_BADGE or LAUNCH_VIEW whose decode loses, reorders
    // or truncates a path, takes a word after the last block or a padding
    // byte that is not zero, or whose builder takes a path out of range.
    #[test]
    fn a_paths_request_reads_back_as_built()
    {
        let job = crate::badge::Badge::with_identity_bits(JOB, JOB_RIGHT_LAUNCH, 7).raw();
        let paths = Paths::new(&[b"/", b"/settings/common", b"/temp"]).unwrap();
        // Whether `msg` on `badge` is admitted and reads back as `want`.
        let read = |msg: &IpcMessage, badge: u64, want: &[&[u8]]| {
            let msg = IpcMessage { badge, ..*msg };
            let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).ok()?;
            let read = if admitted.op() == ViewOp::LaunchView
            {
                decode_launch(&admitted).map(|launch| launch.paths)
            }
            else
            {
                decode_paths(&admitted)
            };
            Some(read.map(|read| read.iter().eq(want.iter().copied())))
        };
        let want: [&[u8]; 3] = [b"/", b"/settings/common", b"/temp"];
        let badge = job_badge_message(&paths, 8);
        assert_eq!(badge.caps(), &[8]);
        assert_eq!(read(&badge, LEADER_RESOLVER_BADGE, &want), Some(Ok(true)));
        let launch = launch_view_message(&paths, None, 9).unwrap();
        assert_eq!(launch.caps(), &[9]);
        assert_eq!(read(&launch, job, &want), Some(Ok(true)));
        let none = Paths::new(&[]).unwrap();
        assert_eq!(
            read(&job_badge_message(&none, 8), LEADER_RESOLVER_BADGE, &[]),
            Some(Ok(true))
        );
        let invalid = Some(Err(viewd_errors::INVALID_ARGUMENT));
        let mut trailing = IpcMessage::builder(JOB_BADGE)
            .words(0, badge.words())
            .word(badge.word_count(), 0)
            .cap(8)
            .build();
        trailing.badge = LEADER_RESOLVER_BADGE;
        assert_eq!(read(&trailing, LEADER_RESOLVER_BADGE, &[]), invalid);
        // Word 2 holds the first path's one byte, then its padding.
        let padded = IpcMessage::builder(JOB_BADGE)
            .words(0, badge.words())
            .word(2, badge.word(2) | (1 << 8))
            .cap(8)
            .build();
        assert_eq!(read(&padded, LEADER_RESOLVER_BADGE, &[]), invalid);
        let many = IpcMessage::builder(JOB_BADGE)
            .word(0, PATHS_MAX as u64 + 1)
            .cap(8)
            .build();
        assert_eq!(read(&many, LEADER_RESOLVER_BADGE, &[]), invalid);
        let long = IpcMessage::builder(JOB_BADGE)
            .word(0, 1)
            .word(1, SESSION_PATH_MAX as u64 + 1)
            .cap(8)
            .build();
        assert_eq!(read(&long, LEADER_RESOLVER_BADGE, &[]), invalid);
        assert!(Paths::new(&[b""]).is_none());
        assert!(Paths::new(&[&[b'/'; SESSION_PATH_MAX + 1]]).is_none());
        assert!(Paths::new(&[b"/".as_slice(); PATHS_MAX + 1]).is_none());
        assert!(Paths::new(&[[b'/'; 16].as_slice(); PATHS_MAX]).is_some());
        let longest = [b'/'; SESSION_PATH_MAX];
        assert!(Paths::new(&[longest.as_slice(); 1]).is_some());
        // An app's own storage is named whatever its identifier's length.
        for prefix in [b"/apps/".as_slice(), b"/settings/", b"/containers/"]
        {
            let named = [prefix, &[b'a'; CREATE_APP_IDENTIFIER_MAX]].concat();
            let named = [named.as_slice()];
            let own = Paths::new(&named).unwrap();
            assert_eq!(
                read(&job_badge_message(&own, 8), LEADER_RESOLVER_BADGE, &named),
                Some(Ok(true))
            );
        }
        // Two of the longest fill 70 words, past a message's.
        assert!(Paths::new(&[longest.as_slice(); 2]).is_none());
        assert!(job_badge_message(&Paths::new(&[longest.as_slice()]).unwrap(), 8).word_count() > 1);
    }

    // Defect caught: a LAUNCH_VIEW whose working directory is lost, read when
    // its flag is clear, taken with a word after it or a bit beside the flag,
    // or built past the message's words.
    #[test]
    fn a_launchs_working_directory_reads_back_as_built()
    {
        let job = crate::badge::Badge::with_identity_bits(JOB, JOB_RIGHT_LAUNCH, 7).raw();
        // Whether `msg` reads back as the paths `paths` and the working
        // directory `cwd`.
        let read =
            |msg: &IpcMessage, paths: &[&[u8]], cwd: Option<&[u8]>| {
                let msg = IpcMessage { badge: job, ..*msg };
                let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).ok()?;
                Some(decode_launch(&admitted).map(|launch| {
                    launch.paths.iter().eq(paths.iter().copied()) && launch.cwd == cwd
                }))
            };
        let files: [&[u8]; 1] = [b"/files"];
        let paths = Paths::new(&files).unwrap();
        let launch = launch_view_message(&paths, Some(b"/files/doc"), 9).unwrap();
        assert_eq!(launch.word(0), 1 | LAUNCH_CWD);
        assert_eq!(read(&launch, &files, Some(b"/files/doc")), Some(Ok(true)));
        let bare = launch_view_message(&paths, None, 9).unwrap();
        assert_eq!(read(&bare, &files, None), Some(Ok(true)));
        let invalid = Some(Err(viewd_errors::INVALID_ARGUMENT));
        let flagged = IpcMessage::builder(LAUNCH_VIEW)
            .words(0, bare.words())
            .word(0, bare.word(0) | LAUNCH_CWD)
            .cap(9)
            .build();
        assert_eq!(read(&flagged, &files, None), invalid);
        let unflagged = IpcMessage::builder(LAUNCH_VIEW)
            .words(0, launch.words())
            .word(0, 1)
            .cap(9)
            .build();
        assert_eq!(read(&unflagged, &files, None), invalid);
        let other_bit = IpcMessage::builder(LAUNCH_VIEW)
            .words(0, launch.words())
            .word(0, launch.word(0) | (1 << 34))
            .cap(9)
            .build();
        assert_eq!(read(&other_bit, &files, None), invalid);
        assert!(launch_view_message(&paths, Some(b""), 9).is_none());
        let longest = [b'/'; CWD_PATH_MAX];
        let no_paths = Paths::new(&[]).unwrap();
        let full = launch_view_message(&no_paths, Some(&longest), 9).unwrap();
        assert_eq!(full.word_count(), MSG_DATA_WORDS_MAX);
        assert_eq!(read(&full, &[], Some(&longest)), Some(Ok(true)));
        assert!(launch_view_message(&no_paths, Some(&[b'/'; CWD_PATH_MAX + 1]), 9).is_none());
        assert!(launch_view_message(&paths, Some(&longest), 9).is_none());
    }

    // Defect caught: an INHERIT_VIEW whose working directory is lost, read
    // when its flag is clear, taken with a word after it or a bit beside the
    // flag or a count, or built empty or past its bound.
    #[test]
    fn an_inherits_working_directory_reads_back_as_built()
    {
        let job = crate::badge::Badge::with_identity_bits(JOB, JOB_RIGHT_LAUNCH, 7).raw();
        let read = |msg: &IpcMessage| {
            let msg = IpcMessage { badge: job, ..*msg };
            let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).ok()?;
            Some(decode_inherit(&admitted).map(|cwd| cwd.map(<[u8]>::to_vec)))
        };
        let inherit = inherit_view_message(Some(b"/files/doc"), 9).unwrap();
        assert_eq!(inherit.caps(), &[9]);
        assert_eq!(inherit.word(0), LAUNCH_CWD);
        assert_eq!(read(&inherit), Some(Ok(Some(b"/files/doc".to_vec()))));
        let bare = inherit_view_message(None, 9).unwrap();
        assert_eq!(bare.word_count(), 1);
        assert_eq!(read(&bare), Some(Ok(None)));
        let invalid = Some(Err(viewd_errors::INVALID_ARGUMENT));
        let counted = IpcMessage::builder(INHERIT_VIEW)
            .words(0, inherit.words())
            .word(0, 1 | LAUNCH_CWD)
            .cap(9)
            .build();
        assert_eq!(read(&counted), invalid);
        let count = IpcMessage::builder(INHERIT_VIEW)
            .words(0, bare.words())
            .word(0, 1)
            .cap(9)
            .build();
        assert_eq!(read(&count), invalid);
        let other_bit = IpcMessage::builder(INHERIT_VIEW)
            .words(0, inherit.words())
            .word(0, LAUNCH_CWD | (1 << 33))
            .cap(9)
            .build();
        assert_eq!(read(&other_bit), invalid);
        let trailing = IpcMessage::builder(INHERIT_VIEW)
            .words(0, inherit.words())
            .word(inherit.word_count(), 0)
            .cap(9)
            .build();
        assert_eq!(read(&trailing), invalid);
        let trailing_bare = IpcMessage::builder(INHERIT_VIEW)
            .words(0, bare.words())
            .word(1, 0)
            .cap(9)
            .build();
        assert_eq!(read(&trailing_bare), invalid);
        let empty = IpcMessage::builder(INHERIT_VIEW)
            .word(0, LAUNCH_CWD)
            .word(1, 0)
            .cap(9)
            .build();
        assert_eq!(read(&empty), invalid);
        let long = IpcMessage::builder(INHERIT_VIEW)
            .word(0, LAUNCH_CWD)
            .word(1, CWD_PATH_MAX as u64 + 1)
            .cap(9)
            .build();
        assert_eq!(read(&long), invalid);
        let longest = [b'/'; CWD_PATH_MAX];
        let full = inherit_view_message(Some(&longest), 9).unwrap();
        assert_eq!(read(&full), Some(Ok(Some(longest.to_vec()))));
        assert!(inherit_view_message(Some(b""), 9).is_none());
        assert!(inherit_view_message(Some(&[b'/'; CWD_PATH_MAX + 1]), 9).is_none());
    }

    // Defect caught: an ADOPT_LEADER whose instance is lost or truncated,
    // taken with a word after it, or built empty or past its bound.
    #[test]
    fn an_adopt_reads_back_as_built()
    {
        let read = |msg: &IpcMessage| {
            let msg = IpcMessage {
                badge: SESSIOND_BADGE,
                ..*msg
            };
            let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).ok()?;
            Some(decode_adopt(&admitted).map(<[u8]>::len))
        };
        let adopt = adopt_leader_message(b"app-leader", 4, 5).unwrap();
        assert_eq!(adopt.caps(), &[4, 5]);
        assert_eq!(read(&adopt), Some(Ok(10)));
        let console = adopt_leader_message(b"console", 4, 5).unwrap();
        assert_eq!(read(&console), Some(Ok(7)));
        let longest = [b'a'; INSTANCE_MAX];
        let built = adopt_leader_message(&longest, 4, 5).unwrap();
        assert_eq!(read(&built), Some(Ok(INSTANCE_MAX)));
        assert!(adopt_leader_message(b"", 4, 5).is_none());
        assert!(adopt_leader_message(&[b'a'; INSTANCE_MAX + 1], 4, 5).is_none());
        let trailing = IpcMessage::builder(ADOPT_LEADER)
            .words(0, adopt.words())
            .word(adopt.word_count(), 0)
            .cap(4)
            .cap(5)
            .build();
        assert_eq!(read(&trailing), Some(Err(viewd_errors::INVALID_ARGUMENT)));
    }

    // Defect caught: a job started on sessiond's resolver or a launcher's,
    // which carry no right to start one; a launch on a badge without the
    // right to launch, or on the leader's resolver; an ADOPT_LEADER from
    // anyone but sessiond.
    #[test]
    fn the_launch_rows_need_their_kinds_and_rights()
    {
        let paths = Paths::new(&[b"/temp"]).unwrap();
        let badge = job_badge_message(&paths, 8);
        assert_eq!(admit(&badge, LEADER_RESOLVER_BADGE), Ok(ViewOp::JobBadge));
        let uncharged = IpcMessage::builder(JOB_BADGE)
            .words(0, badge.words())
            .build();
        assert_eq!(
            admit(&uncharged, LEADER_RESOLVER_BADGE),
            Err(Refusal::CapCount)
        );
        assert_eq!(admit(&badge, RESOLVER_BADGE), Err(Refusal::MissingRight));
        assert_eq!(admit(&badge, SESSIOND_BADGE), Err(Refusal::WrongKind));
        let resolve = resolve_message(b"hello").unwrap();
        assert_eq!(admit(&resolve, LEADER_RESOLVER_BADGE), Ok(ViewOp::Resolve));
        let launch = launch_view_message(&paths, None, 9).unwrap();
        let launcher = |rights| crate::badge::Badge::with_identity_bits(JOB, rights, 7).raw();
        assert_eq!(
            admit(&launch, launcher(JOB_RIGHT_LAUNCH)),
            Ok(ViewOp::LaunchView)
        );
        assert_eq!(
            admit(&launch, launcher(JOB_RIGHT_LEADER)),
            Err(Refusal::MissingRight)
        );
        assert_eq!(
            admit(&launch, LEADER_RESOLVER_BADGE),
            Err(Refusal::WrongKind)
        );
        let mut bare = launch;
        bare.replace_caps(&[]);
        assert_eq!(
            admit(&bare, launcher(JOB_RIGHT_LAUNCH)),
            Err(Refusal::CapCount)
        );
        let adopt = adopt_leader_message(b"console", 4, 5).unwrap();
        assert_eq!(admit(&adopt, SESSIOND_BADGE), Ok(ViewOp::AdoptLeader));
        let mut no_cap = adopt;
        no_cap.replace_caps(&[]);
        assert_eq!(admit(&no_cap, SESSIOND_BADGE), Err(Refusal::CapCount));
        let mut installer_only = adopt;
        installer_only.replace_caps(&[4]);
        assert_eq!(
            admit(&installer_only, SESSIOND_BADGE),
            Err(Refusal::CapCount)
        );
        assert_eq!(
            admit(&adopt, LEADER_RESOLVER_BADGE),
            Err(Refusal::WrongKind)
        );
        assert_eq!(
            admit(&adopt, launcher(JOB_RIGHT_LAUNCH)),
            Err(Refusal::WrongKind)
        );
    }

    // Defect caught: an INIT reply read with a missing root or count, or one
    // that carries a word sessiond could take for more than a count.
    #[test]
    fn an_init_answer_reads_back()
    {
        let answer = InitAnswer {
            apps: 3,
            commands: 5,
            refused: 1,
        };
        assert_eq!(InitAnswer::from_reply(&answer.reply(9)), Some((answer, 9)));
        assert_eq!(
            InitAnswer::from_reply(&IpcMessage::new(viewd_errors::SUCCESS)),
            None
        );
        let more = IpcMessage::builder(viewd_errors::SUCCESS)
            .words(0, &[3, 5, 1, u64::MAX])
            .cap(9)
            .build();
        assert_eq!(InitAnswer::from_reply(&more), None);
    }

    // Defect caught: REFERRALS served on a resolver without the jobs right (a
    // launcher reading or refusing the leader's referrals) or on a job badge;
    // TICKET served on a resolver or a badge without the right to launch; a
    // request of either with words or caps past the row's.
    #[test]
    fn the_referral_rows_need_their_kinds_and_rights()
    {
        let next = referrals_message(ReferralsRequest::Next { after: 0 });
        assert_eq!(admit(&next, LEADER_RESOLVER_BADGE), Ok(ViewOp::Referrals));
        assert_eq!(admit(&next, RESOLVER_BADGE), Err(Refusal::MissingRight));
        let launcher = |rights| crate::badge::Badge::with_identity_bits(JOB, rights, 7).raw();
        assert_eq!(
            admit(&next, launcher(JOB_RIGHT_LAUNCH)),
            Err(Refusal::WrongKind)
        );
        let ticket = ticket_message(TicketRequest {
            ticket: 3,
            signal: Some(9),
        });
        assert_eq!(
            admit(&ticket, launcher(JOB_RIGHT_LAUNCH)),
            Ok(ViewOp::Ticket)
        );
        assert_eq!(
            admit(&ticket, launcher(JOB_RIGHT_LEADER)),
            Err(Refusal::MissingRight)
        );
        assert_eq!(
            admit(&ticket, LEADER_RESOLVER_BADGE),
            Err(Refusal::WrongKind)
        );
        let mut two_caps = ticket;
        two_caps.replace_caps(&[9, 10]);
        assert_eq!(
            admit(&two_caps, launcher(JOB_RIGHT_LAUNCH)),
            Err(Refusal::CapCount)
        );
        let long = IpcMessage::builder(TICKET).word(0, 3).word(1, 0).build();
        assert_eq!(
            admit(&long, launcher(JOB_RIGHT_LAUNCH)),
            Err(Refusal::WordCount)
        );
        let short = IpcMessage::builder(REFERRALS)
            .word(0, REFERRAL_NEXT)
            .build();
        assert_eq!(
            admit(&short, LEADER_RESOLVER_BADGE),
            Err(Refusal::WordCount)
        );
    }

    // Defect caught: VOLUME_PLACER served on a resolver without the jobs right
    // (a launcher minting a placer) or with a word or a cap; ADD_VOLUME served
    // on anything but a placer, on a placer badge without the right, or with
    // no root or two; any other label served on a placer.
    #[test]
    fn the_volume_rows_need_their_kinds_and_rights()
    {
        let placer = IpcMessage::builder(VOLUME_PLACER).build();
        assert_eq!(
            admit(&placer, LEADER_RESOLVER_BADGE),
            Ok(ViewOp::VolumePlacer)
        );
        assert_eq!(admit(&placer, RESOLVER_BADGE), Err(Refusal::MissingRight));
        let worded = IpcMessage::builder(VOLUME_PLACER).word(0, 0).build();
        assert_eq!(
            admit(&worded, LEADER_RESOLVER_BADGE),
            Err(Refusal::WordCount)
        );
        let mut capped = placer;
        capped.replace_caps(&[9]);
        assert_eq!(
            admit(&capped, LEADER_RESOLVER_BADGE),
            Err(Refusal::CapCount)
        );
        let add = add_volume_message(b"media", 9).unwrap();
        assert_eq!(admit(&add, VOLUME_PLACER_BADGE), Ok(ViewOp::AddVolume));
        assert_eq!(admit(&add, LEADER_RESOLVER_BADGE), Err(Refusal::WrongKind));
        let launcher = crate::badge::Badge::with_identity_bits(JOB, JOB_RIGHT_LAUNCH, 7).raw();
        assert_eq!(admit(&add, launcher), Err(Refusal::WrongKind));
        let bare =
            crate::badge::Badge::with_identity_bits(VOLUME, crate::badge::Rights::NONE, 0).raw();
        assert_eq!(admit(&add, bare), Err(Refusal::MissingRight));
        let mut rootless = add;
        rootless.replace_caps(&[]);
        assert_eq!(
            admit(&rootless, VOLUME_PLACER_BADGE),
            Err(Refusal::CapCount)
        );
        let mut two = add;
        two.replace_caps(&[9, 10]);
        assert_eq!(admit(&two, VOLUME_PLACER_BADGE), Err(Refusal::CapCount));
        for other in [
            referrals_message(ReferralsRequest::Next { after: 0 }),
            placer,
            ticket_message(TicketRequest {
                ticket: 1,
                signal: None,
            }),
        ]
        {
            assert_eq!(admit(&other, VOLUME_PLACER_BADGE), Err(Refusal::WrongKind));
        }
    }

    /// Whether the [`ADD_VOLUME`] `msg` reads on a placer as `want`.
    fn add_volume_reads(msg: &IpcMessage, want: Result<(&[u8], u64), u64>) -> bool
    {
        let admitted = crate::gate::gate_with(&TABLE, msg, |_| {}).unwrap();
        decode_add_volume(&admitted) == want
    }

    // Defect caught: an ADD_VOLUME whose name is cut, read past its block,
    // read with a padding byte set or a word after it, or whose root is lost;
    // one built of an empty name or one past VOLUME_NAME_MAX.
    #[test]
    fn an_add_volume_reads_back_as_built_and_refuses_the_rest()
    {
        let longest = [b'a'; VOLUME_NAME_MAX];
        for name in [b"m".as_slice(), b"media", &longest]
        {
            let msg = IpcMessage {
                badge: VOLUME_PLACER_BADGE,
                ..add_volume_message(name, 9).unwrap()
            };
            assert!(add_volume_reads(&msg, Ok((name, 9))));
        }
        assert!(add_volume_message(b"", 9).is_none());
        assert!(add_volume_message(&[b'a'; VOLUME_NAME_MAX + 1], 9).is_none());
        let built = add_volume_message(b"media", 9).unwrap();
        let invalid = Err(viewd_errors::INVALID_ARGUMENT);
        let refused = |words: &[u64]| {
            let mut msg = IpcMessage::builder(ADD_VOLUME).words(0, words).build();
            msg.replace_caps(&[9]);
            msg.badge = VOLUME_PLACER_BADGE;
            add_volume_reads(&msg, invalid)
        };
        let words = built.words();
        assert!(refused(&[words[0], words[1], 0]));
        assert!(refused(&[words[0], words[1] | (1 << 56)]));
        assert!(refused(&[9, words[1]]));
        assert!(refused(&[0, words[1]]));
        assert!(refused(&[VOLUME_NAME_MAX as u64 + 1, words[1]]));
    }

    /// The [`REFERRALS`] request `msg` reads on the leader's resolver.
    fn referrals_read(msg: &IpcMessage) -> Result<ReferralsRequest, u64>
    {
        let msg = IpcMessage {
            badge: LEADER_RESOLVER_BADGE,
            ..*msg
        };
        let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).unwrap();
        decode_referrals(&admitted)
    }

    // Defect caught: a REFERRALS verb read as another, a WATCH that loses its
    // signal or takes none, a NEXT or REFUSE that carries a cap the view
    // service would never delete, or an unknown verb served.
    #[test]
    fn a_referrals_request_reads_back_as_built_and_refuses_the_rest()
    {
        for request in [
            ReferralsRequest::Next { after: 0 },
            ReferralsRequest::Next { after: u64::MAX },
            ReferralsRequest::Refuse { ticket: 4 },
            ReferralsRequest::Watch { signal: 9 },
        ]
        {
            assert_eq!(referrals_read(&referrals_message(request)), Ok(request));
        }
        let refused = |verb: u64, argument: u64, caps: &[u64]| {
            let mut msg = IpcMessage::builder(REFERRALS)
                .word(0, verb)
                .word(1, argument)
                .build();
            msg.replace_caps(caps);
            referrals_read(&msg)
        };
        let invalid = Err(viewd_errors::INVALID_ARGUMENT);
        assert_eq!(refused(REFERRAL_NEXT, 0, &[9]), invalid);
        assert_eq!(refused(REFERRAL_REFUSE, 1, &[9]), invalid);
        assert_eq!(refused(REFERRAL_WATCH, 0, &[]), invalid);
        assert_eq!(refused(REFERRAL_WATCH, 1, &[9]), invalid);
        assert_eq!(refused(3, 0, &[]), invalid);
    }

    // Defect caught: a TICKET whose ticket or signal is lost or invented.
    #[test]
    fn a_ticket_request_reads_back_as_built()
    {
        let launcher = crate::badge::Badge::with_identity_bits(JOB, JOB_RIGHT_LAUNCH, 7).raw();
        for request in [
            TicketRequest {
                ticket: 1,
                signal: None,
            },
            TicketRequest {
                ticket: u64::MAX,
                signal: Some(9),
            },
        ]
        {
            let msg = IpcMessage {
                badge: launcher,
                ..ticket_message(request)
            };
            let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).unwrap();
            assert_eq!(decode_ticket(&admitted), request);
        }
    }

    // Defect caught: a referral answer read with its masks swapped or its
    // names cut, one built with no entry, overlapping masks, an unknown bit
    // or ticket zero, or a reply read with a cap, a word past the entry or a
    // padding byte set; a pending reply read with another label or ticket 0.
    #[test]
    fn a_referral_answer_reads_back_and_refuses_the_rest()
    {
        let answer = ReferralAnswer {
            ticket: 5,
            read_write: REFERRED_FILES
                | (1 << (REFERRED_VOLUMES_SHIFT + 2))
                | (1 << REFERRED_SPACES_SHIFT),
            read_only: REFERRED_WHOLE | REFERRED_TEMP | (1 << REFERRED_VOLUMES_SHIFT),
            identifier: b"org.example.app",
            entry: b"main",
        };
        let reply = answer.reply().unwrap();
        assert_eq!(ReferralAnswer::from_reply(&reply), Some(answer));
        for bad in [
            ReferralAnswer {
                ticket: 0,
                ..answer
            },
            ReferralAnswer {
                read_write: 0,
                read_only: 0,
                ..answer
            },
            ReferralAnswer {
                read_only: REFERRED_FILES,
                ..answer
            },
            ReferralAnswer {
                read_write: REFERRED_ALL + 1,
                ..answer
            },
            ReferralAnswer {
                read_only: 1 << (REFERRED_VOLUMES_SHIFT as usize + VOLUMES_MAX),
                ..answer
            },
            ReferralAnswer {
                read_only: 1 << (REFERRED_SPACES_SHIFT as usize + SPACES_MAX),
                ..answer
            },
            ReferralAnswer {
                identifier: b"",
                ..answer
            },
            ReferralAnswer {
                entry: b"",
                ..answer
            },
        ]
        {
            assert!(bad.reply().is_none(), "{bad:?}");
        }
        let mut with_cap = reply;
        with_cap.replace_caps(&[3]);
        assert_eq!(ReferralAnswer::from_reply(&with_cap), None);
        let words = reply.words();
        let longer = IpcMessage::builder(viewd_errors::SUCCESS)
            .words(0, words)
            .word(words.len(), 0)
            .build();
        assert_eq!(ReferralAnswer::from_reply(&longer), None);
        let padded = IpcMessage::builder(viewd_errors::SUCCESS)
            .words(0, words)
            .word(5, words[5] | (1 << 56))
            .build();
        assert_eq!(ReferralAnswer::from_reply(&padded), None);
        assert_eq!(pending_ticket(&pending_reply(7)), Some(7));
        assert_eq!(pending_ticket(&pending_reply(0)), None);
        let refused = IpcMessage::builder(viewd_errors::REFERRALS_FULL)
            .word(0, 7)
            .build();
        assert_eq!(pending_ticket(&refused), None);
    }

    // Defect caught: a client that sends a refused request again without a
    // pause, with a pause that grows without bound, past the bound, or into
    // its own deadline, so a spawn spins on the jobs thread, answers long
    // after the walk that held it back ended, or ends `TimedOut` at the
    // deadline rather than with the refusal.
    #[test]
    fn a_busy_wait_doubles_its_pause_and_ends_at_its_bound_or_deadline()
    {
        let mut last = 0;
        let mut pauses = [0; 8];
        for pause in &mut pauses
        {
            last = busy_pause(last, 0, None).unwrap();
            *pause = last;
        }
        assert_eq!(pauses, [2, 4, 8, 16, 32, 64, 64, 64]);
        assert_eq!(busy_pause(64, BUSY_WAIT_MS - 10, None), Some(10));
        assert_eq!(busy_pause(64, BUSY_WAIT_MS, None), None);
        assert_eq!(busy_pause(64, u64::MAX, None), None);
        assert_eq!(busy_pause(4, 0, Some(9)), Some(8));
        assert_eq!(busy_pause(4, 0, Some(8)), None);
        assert_eq!(busy_pause(64, 0, Some(5)), None);
        assert_eq!(busy_pause(0, 0, Some(0)), None);
    }
}
