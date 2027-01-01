// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/sessiond_labels.rs

//! sessiond's labels (services/sessiond/docs/ipc-interface.md): an interface
//! registers itself and opens operator sessions, pwrmgr ends every session
//! before the machine goes down (and admits opens again when it does not),
//! and a stop-authority holder lists and stops the programs of those sessions
//! (docs/session-supervision.md).
//!
//! sessiond serves five endpoints, and a sixth, its resolve endpoint, when it
//! holds its identity key, each through the request gate ([`crate::gate`])
//! and a table of its own. Its service endpoint, one of the two its
//! recipe provides, serves the interface labels on client badges, and
//! [`HOLD_ROOTS`] and [`READ_STATEMENT`] in a services-layer image, by
//! [`SERVICE_TABLE`]: svcmgr mints them on the recipe's `provides` entries,
//! [`crate::published_names::SESSIOND_OPERATOR`] carrying
//! [`OPERATOR_AUTHORITY`]. Its shutdown endpoint, the other, serves
//! [`END_SESSIONS`] and [`RESUME_SESSIONS`] by [`SHUTDOWN_TABLE`] on the badge
//! of the `provides` entry carrying [`SHUTDOWN_AUTHORITY`]: one thread of
//! sessiond's alone receives on it, so no request on the service endpoint
//! stands ahead of a shutdown. Its stop endpoint, the one its recipe's
//! `stop_endpoint` key has svcmgr create, serves [`crate::stop_labels`] on a
//! badge of the stop kind [`crate::stop_labels::STOP_AUTHORITY`], by
//! [`STOP_TABLE`]: only the SEND svcmgr hands a stop-authority holder carries
//! it, and one thread of sessiond's alone receives on it. Its two round
//! endpoints, which it creates, serve [`crate::bootstrap::REQUEST`] on a
//! client badge with no right, by [`crate::bootstrap::TABLE`]: the view services'
//! and the configuration reader's, on which each such process holds a SEND and
//! asks for its named rounds ([`crate::bootstrap::pack_named`]). The identity
//! of a view service's badge names its session; that of the configuration
//! reader's, which belongs to no session, names its run. Its resolve endpoint,
//! which it creates when it holds the key it draws clients' identities under,
//! serves [`RESOLVE_ENDPOINT`] on a client badge, by [`RESOLVE_TABLE`]: the
//! resolvers a client session's leader holds of the endpoints of server
//! profiles that revoke their endpoints at each restart, each badge's identity
//! naming the session by its bootstrap identity and its one right naming the
//! profile's `uses` entry by its index; one thread of sessiond's alone
//! receives on it. Each gate refuses every request its table has no row for,
//! the other endpoints' labels among them, with
//! [`crate::gate::REQUEST_REFUSED`], and deletes its capabilities; the reply
//! codes below answer the refusals the handlers make on a request's content.
//! The interface labels avoid the stop labels' values.
//!
//! An interface is of one kind, which the rights of the badge it registered
//! on name ([`interface_id`]): image policy binds profiles to that kind's id,
//! and an interface opens a session of a profile bound to it alone.
//!
//! An interface names itself by a nonce, a random nonzero value it draws and
//! registers ([`REGISTER_INTERFACE`]). The nonce names it among the interfaces
//! registered on one badge: a request on another badge names no interface by
//! it ([`UNKNOWN_INTERFACE`]), while a holder of the same badge who learns it
//! acts as that interface. sessiond counts what an interface takes against
//! its badge: its interfaces, their sessions, and the requests of theirs it
//! serves at once that wait on another process ([`BUSY`]). Every holder of
//! one published name holds one badge, so they share one count.
//!
//! A session is named, to its interface and to a stop-authority holder alike,
//! by its key: a value with bit 63 set. A stop-authority holder's key without
//! that bit names a job of a session, by the nonzero key below 2^47 that
//! procmgr drew for it in the latest listing of the session's jobs (`procmgr_labels::LIST_JOBS`): each
//! listing's first page draws fresh keys, and none is a process badge.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Kind, Rights};
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};
use crate::stop_labels;
use crate::svcmgr_labels::{NAME_MAX, NAME_WORDS, pack_name, unpack_name_block};

/// Right of a client badge on sessiond's endpoint, right 0 of kind 0
/// (docs/capability-model.md § Kind and rights pattern): the authority to
/// register an interface and open sessions. svcmgr mints it on the recipe's
/// `sessiond.operator` entry and publishes the SEND under
/// [`crate::published_names::SESSIOND_OPERATOR`].
pub const OPERATOR_AUTHORITY: Rights = Rights::bit::<0>();

/// Right of a client badge on sessiond's shutdown endpoint, right 1 of kind 0:
/// the authority to end every session ([`END_SESSIONS`]) and to admit opens
/// again ([`RESUME_SESSIONS`]). svcmgr mints it on
/// the recipe's `sessiond.shutdown` entry, which pwrmgr's recipe seeds. No
/// badge on the service endpoint carries it, and the rights of the two
/// endpoints share no bit, since one `provides` grammar names both.
pub const SHUTDOWN_AUTHORITY: Rights = Rights::bit::<1>();

/// Right of a client badge on sessiond's service endpoint, right 2 of kind 0:
/// an interface registered on a badge carrying it, beside
/// [`OPERATOR_AUTHORITY`], is a local console ([`CONSOLE_INTERFACE`]),
/// whose sessions take the session slots sessiond keeps in reserve
/// (services/sessiond/README.md § Tables). svcmgr mints it on the recipe's
/// `sessiond.console` entry, which the terminal's recipe seeds.
pub const CONSOLE_AUTHORITY: Rights = Rights::bit::<2>();

/// Right of a client badge on sessiond's service endpoint, right 3 of kind 0:
/// an interface registered on a badge carrying it, beside
/// [`OPERATOR_AUTHORITY`], is a remote one ([`REMOTE_INTERFACE`]), which
/// takes no reserved slot. svcmgr mints it on the recipe's
/// `sessiond.operator` entry, the SEND it publishes for an interface that is
/// not the console.
pub const REMOTE_AUTHORITY: Rights = Rights::bit::<3>();

/// Every right a client badge on sessiond's service endpoint may carry. The
/// service endpoint defines no other kind; the stop endpoint defines the
/// client kind with no right and the stop kind every stop source serves
/// (`crate::stop_labels`), and the shutdown endpoint the client kind with
/// [`SHUTDOWN_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = OPERATOR_AUTHORITY
    .union(CONSOLE_AUTHORITY)
    .union(REMOTE_AUTHORITY);

/// The id under which image policy binds profiles to a local console's
/// interface (`interface.console`): an interface registered on a badge
/// carrying [`CONSOLE_AUTHORITY`].
pub const CONSOLE_INTERFACE: &str = "console";

/// The id under which image policy binds profiles to a remote interface
/// (`interface.remote`): an interface registered on a badge carrying
/// [`REMOTE_AUTHORITY`].
pub const REMOTE_INTERFACE: &str = "remote";

/// The id of the interface a badge carrying `rights` registers: the id of
/// its one interface right, or `None` when it carries neither
/// [`CONSOLE_AUTHORITY`] nor [`REMOTE_AUTHORITY`] or carries both, so no
/// interface is of two kinds and every open of a profile is judged against
/// one `interface.<id>` line. An interface with no id opens no session.
#[must_use]
pub fn interface_id(rights: Rights) -> Option<&'static str>
{
    match (
        rights.contains(CONSOLE_AUTHORITY),
        rights.contains(REMOTE_AUTHORITY),
    )
    {
        (true, false) => Some(CONSOLE_INTERFACE),
        (false, true) => Some(REMOTE_INTERFACE),
        _ => None,
    }
}

/// Register an interface: `data[0]` its nonce, nonzero, `caps[0]` a RECV
/// cap on the end queue the interface registered on itself with procmgr
/// (`procmgr_labels::REGISTER_END_QUEUE`). sessiond ends the interface's
/// sessions when the queue receives the interface's end. Replies
/// [`SUCCESS`]; [`INVALID_ARGUMENT`] for a zero nonce, one already registered
/// on the badge, or a cap that is not such a RECV cap; [`TABLE_FULL`] when the
/// badge holds its quota of interfaces or no interface slot is free to it (the
/// free slots are the console's reserve). A badge that carries
/// [`CONSOLE_AUTHORITY`] registers a local console. The cap of a refused
/// request is deleted.
pub const REGISTER_INTERFACE: u64 = 1;

/// Open a session of a profile for the interface whose nonce is `data[0]`:
/// `data[1]` the length of the profile's name, 1 to `NAME_MAX` bytes, and
/// `data[2..]` the name, packed as `svcmgr_labels::pack_name` packs it in
/// exactly the words it fills, its padding zero ([`pack_open`]); `caps[0]` a
/// POST cap on an event queue of the interface's, which becomes the leader's
/// death relay. sessiond makes the session's budget nodes as the profile
/// sets them, creates the leader the profile names, suspended, contained
/// and charged to the session's jobs node, and opens the session's vfsd
/// endpoint, from whose root the session's view service composes its view. While the
/// profile uses owner storage and no mount is at `/data/owners`, sessiond
/// opens instead the interface's recovery console, the profile image
/// policy's `recovery.<id>` line names. Replies [`SUCCESS`] with `data[0]`
/// the session's key and `data[1]` the profile opened, [`OPENED_ASKED`] or
/// [`OPENED_RECOVERY`]; [`UNKNOWN_INTERFACE`] when no interface
/// holds the nonce (sessiond restarted since it registered);
/// [`INVALID_ARGUMENT`] for a name block out of that form;
/// [`PROFILE_REFUSED`] when sessiond holds no profile of that name that
/// image policy binds to the interface's id ([`interface_id`]) and that
/// starts on an open; [`NOT_READY`] while a profile it, or the recovery
/// console opened in its place, `requires` has no session started; [`OWNERS_ABSENT`] while the profile uses owner storage,
/// no mount is at `/data/owners` and image policy names the interface no
/// recovery console, or when the mount is lost during the open;
/// [`MEMORY_CRITICAL`] while memmgr's pressure level reads `CRITICAL`;
/// [`TABLE_FULL`] when the badge's interfaces hold its quota of sessions or no
/// slot is free to it (the table cannot grow, or the free slots are the
/// console's reserve); [`BUSY`] when no place is free to it;
/// [`SHUTTING_DOWN`] from [`END_SESSIONS`] until a [`RESUME_SESSIONS`];
/// [`INVALID_ARGUMENT`] without a cap;
/// [`CREATE_FAILED`] when the node, the leader, the session's vfsd endpoint or
/// root or its view service is not made, or the view service refuses or does
/// not answer a request (to resolve or adopt the leader among them), with
/// `data[0]` the label of memmgr's, procmgr's, vfsd's or the view service's
/// (`viewd_errors`) refusal, or 0 for a step of sessiond's own (a derivation)
/// and for a call that went unanswered. On every refusal no leader exists: the
/// relay is carried back by [`BUSY`], and otherwise deleted, or posted when a
/// leader made was destroyed again (a death binding failed).
pub const OPEN_SESSION: u64 = 2;

/// [`OPEN_SESSION`]'s `data[1]` on [`SUCCESS`]: the session is of the
/// profile the request names.
pub const OPENED_ASKED: u64 = 0;

/// [`OPEN_SESSION`]'s `data[1]` on [`SUCCESS`]: the session is of the
/// interface's recovery console, opened in place of the profile the request
/// names, which uses owner storage, while no mount is at `/data/owners`
/// (docs/session-supervision.md § Session end, Loss of owners' storage). The
/// interface presents it as the recovery console, never as the profile it
/// asked for.
pub const OPENED_RECOVERY: u64 = 1;

/// Install one of the leader's standard streams: `data[0]` the nonce,
/// `data[1]` the session's key, `data[2]` the direction
/// (`procmgr_labels::PIPE_DIR_STDIN`, `PIPE_DIR_STDOUT` or
/// `PIPE_DIR_STDERR`), `data[3]` the ring capacity, and `caps[0..3]` the
/// ring's memory cap and its data and space notifications, which sessiond
/// passes to procmgr as `procmgr_labels::CONFIGURE_PIPE` on the leader.
/// Replies [`SUCCESS`]; [`UNKNOWN_INTERFACE`]; [`NO_SESSION`] when the key
/// names no session of the interface that has not started, or one hung up
/// ([`HANGUP_CODE`]); [`INVALID_ARGUMENT`] for a direction past
/// `PIPE_DIR_STDERR` or a cap missing; [`CREATE_FAILED`] with `data[0]`
/// procmgr's error; [`BUSY`]. The caps are carried back by [`BUSY`], and moved
/// or deleted with any other reply, and a refusal other than
/// [`UNKNOWN_INTERFACE`], [`NO_SESSION`] and [`BUSY`] ends the session, its
/// relay then posted.
pub const SESSION_STDIO: u64 = 3;

/// Start the session the key in `data[1]` names, of the interface whose
/// nonce is `data[0]`: sessiond starts the leader, whose view and granted
/// table its create installed. Replies [`SUCCESS`]; [`UNKNOWN_INTERFACE`];
/// [`NO_SESSION`], also for a session hung up ([`HANGUP_CODE`]) before its
/// start, which never starts; [`BUSY`]; [`CREATE_FAILED`] with `data[0]` procmgr's error, the
/// session then ended and its relay posted.
pub const START_SESSION: u64 = 4;

/// End every session, before the machine goes down: from its receipt on,
/// every [`OPEN_SESSION`] is refused [`SHUTTING_DOWN`] and no session is
/// restarted. sessiond posts [`TERMINATE_CODE`] to each session's leader
/// through `procmgr_labels::INTERRUPT`, whose default destroys a leader that
/// takes no upcall, waits for the leaders' ends at most the longest shutdown
/// grace of the sessions' profiles (`sessiond_config::policy::shutdown_grace_ms`,
/// at most [`SHUTDOWN_GRACE_CEILING_MS`]), then destroys each leader still
/// running, with every process below it, and posts each relay. No data word
/// and no cap. Replies [`SUCCESS`] with `data[0]` the sessions ended, once
/// every leader is destroyed. pwrmgr calls it before logd's flush
/// with a deadline of [`SHUTDOWN_GRACE_CEILING_MS`]
/// (docs/session-supervision.md § Session end).
pub const END_SESSIONS: u64 = 7;

/// Admit opens again after [`END_SESSIONS`]: the power-off or reset it came
/// before did not take effect, and the machine runs on. The sessions it ended
/// stay ended. No data word and no cap. Replies [`SUCCESS`]. pwrmgr calls it,
/// with a deadline of [`SHUTDOWN_GRACE_CEILING_MS`], whenever its act returns
/// (docs/session-supervision.md § Session end).
pub const RESUME_SESSIONS: u64 = 8;

/// The bound on the shutdown step, in milliseconds: pwrmgr's deadline on
/// [`END_SESSIONS`], past which it goes on with the shutdown whether or not
/// sessiond has replied, and on [`RESUME_SESSIONS`].
pub const SHUTDOWN_GRACE_CEILING_MS: u64 = 2_000;

/// The code [`END_SESSIONS`] posts to every leader through
/// `procmgr_labels::INTERRUPT`: the session is ending, and its leader has its
/// profile's shutdown grace to end its jobs and exit. The ASCII of `term`,
/// below 2^32 as an interrupt code is.
pub const TERMINATE_CODE: u64 = 0x7465_726d;

/// The data words an [`OPEN_SESSION`] carries at most: the nonce, the name's
/// length and a `NAME_MAX`-byte name.
pub const OPEN_WORDS_MAX: usize = 2 + NAME_WORDS;

/// The data words of an [`OPEN_SESSION`] by the interface `nonce` of the
/// profile `profile`, and how many of them the request carries; `None` for
/// an empty name or one longer than `NAME_MAX`.
#[must_use]
pub fn pack_open(nonce: u64, profile: &[u8]) -> Option<([u64; OPEN_WORDS_MAX], usize)>
{
    if profile.is_empty()
    {
        return None;
    }
    let mut name = [0; NAME_WORDS];
    let used = pack_name(profile, &mut name)?;
    let mut words = [0; OPEN_WORDS_MAX];
    let (head, tail) = words.split_at_mut(2);
    head.copy_from_slice(&[nonce, profile.len() as u64]);
    for (word, packed) in tail.iter_mut().zip(name)
    {
        *word = packed;
    }
    Some((words, used.saturating_add(2)))
}

/// The nonce and the profile's name an [`OPEN_SESSION`]'s data words
/// `words` carry, the name zero-padded to `NAME_MAX` with its length;
/// `None` unless the words are exactly the ones [`pack_open`] makes for a
/// name of 1 to `NAME_MAX` bytes: a length out of bounds, a word missing or
/// one too many, or a padding byte that is not zero.
#[must_use]
pub fn unpack_open(words: &[u64]) -> Option<(u64, [u8; NAME_MAX], usize)>
{
    let (&nonce, block) = words.split_first()?;
    let (name, len) = unpack_name_block(block)?;
    Some((nonce, name, len))
}

/// The nonce of the held interface, in a services-layer image only: there
/// sessiond's recipe gives it the argument [`HOLD_ARG`], and a
/// [`REGISTER_INTERFACE`] under this nonce holds the service thread that took
/// it until one entry arrives on the end queue the request carries, so svctest
/// can show the stop and shutdown endpoints answering while requests on the
/// service endpoint are held. Without the argument the nonce is an ordinary one.
pub const HOLD_NONCE: u64 = 0x686f_6c64_6e6f_6e63;

/// sessiond's `argv[1]` in a services-layer image, which makes it hold a
/// registration under [`HOLD_NONCE`].
pub const HOLD_ARG: &str = "hold";

/// sessiond's `argv[1]` in the usertest image, whose recipe seeds it, after
/// `vfsd.sessions`, `logd.sessions`, `timed` and `devmgr.phase`, with
/// [`TEST_SEEDS`] in that order: sessiond then takes those seeds under their names, a profile's
/// `seeds` key names those its sessions' view service receives and grants to a
/// launch whose image grant names them ([`TEST_SEEDS`]; no leader receives
/// one), and its `on_exit = shutdown` powers the system off with
/// `pwrmgr.shutdown` when its leader exits (docs/testing.md § Test-image
/// exception). Without the argument sessiond takes no such seed and refuses a
/// profile that names one.
pub const TEST_SEEDS_ARG: &str = "test-seeds";

/// The seeds sessiond takes under [`TEST_SEEDS_ARG`], by name, in the order
/// its usertest-image recipe's `seed` key lists them after its two session
/// minters, `timed` and `devmgr.phase`. The first is the authority sessiond powers off with,
/// which no session receives; a profile's `seeds` key names any of the others
/// for its sessions' view service, which takes them in
/// `viewd_labels::NAMED_CAPS`.
pub const TEST_SEEDS: [&str; 4] = [
    "pwrmgr.shutdown",
    "pwrmgr.deny",
    "logd.query",
    "logd.control",
];

/// The index in [`TEST_SEEDS`] of `pwrmgr.shutdown`.
pub const TEST_SEED_SHUTDOWN: usize = 0;

/// The name under which, under [`HOLD_ARG`], every leader's granted table
/// holds a Notification of sessiond's, which svctest's leader finds by name.
pub const HOLD_NOTIFICATION_NAME: &str = "svctest.notification";

/// The name under which, under [`HOLD_ARG`], every leader's granted table
/// holds an `EventQueue` of sessiond's.
pub const HOLD_QUEUE_NAME: &str = "svctest.event-queue";

/// Give svctest copies of a session's roots, in a services-layer image
/// only: under [`HOLD_ARG`], `data[0]` the nonce of the interface and
/// `data[1]` the key of one of its sessions, which has not ended. Replies
/// [`SUCCESS`] with copies, in this order, of the session's vfsd root, at
/// `/`, its owner root, the leader's root its view service
/// composed, and the launcher's SEND on the view service's request endpoint
/// (`viewd_labels::RESOLVER_NAME`), each of them sessiond holds, each
/// derived from sessiond's, so the revoke that ends the session's endpoints
/// ends them; [`UNKNOWN_INTERFACE`]; [`NO_SESSION`]
/// when the key names no live session of the interface. Without the argument
/// every request is refused [`INVALID_ARGUMENT`], so svctest's phases can
/// show a node capability of an ended session sessiond created dead.
pub const HOLD_ROOTS: u64 = 9;

/// Read the machine's provisioning statement now, in a services-layer image
/// only: under [`HOLD_ARG`], where sessiond makes no read of its own at boot,
/// one read is made as the boot read is (docs/session-supervision.md § The
/// configuration reader), `data[0]` its mode: [`READ_PLAIN`],
/// [`READ_FAULT`], [`READ_AS_REFUSE`] or [`READ_HANG`]. The first read sessiond accepts
/// applies the statement's machine profiles; a later one judges the
/// statement and applies nothing. Replies [`SUCCESS`] with `data[0]` the
/// statement's `sequence`, `data[1]` the machine profiles taken and
/// `data[2]` those refused, each logged, and `data[3]` 1 when the read
/// applied the statement; [`STATEMENT_REFUSED`] with `data[0]` the cause
/// ([`REFUSED_POLICY`] and the others) and `data[1]` its code (procmgr's
/// for [`REFUSED_INDEX`], the index's `sequence` for
/// [`REFUSED_SEQUENCE`], the `procmgr_labels::ObserverEvent` word of the
/// reader's end for [`REFUSED_READER`] (0 only for its deadline),
/// the failed call's code for [`REFUSED_UNMADE`], else 0). Without the
/// argument every request is refused [`INVALID_ARGUMENT`], and so is a
/// mode word that names no mode; either is refused [`BUSY`] first when no
/// thread is free to the badge.
pub const READ_STATEMENT: u64 = 10;

/// [`READ_STATEMENT`]'s mode: a read as sessiond's boot read makes it.
pub const READ_PLAIN: u64 = 0;

/// [`READ_STATEMENT`]'s mode: the service fixture
/// (`/system/tests/fixtures/service-modes`, mode `fault`) is
/// created in the reader's place, with the reader's node, rounds and
/// deadline, and dies of a fault before it writes a record, so svctest shows a
/// reader's crash refusing the statement while sessiond lives.
pub const READ_FAULT: u64 = 1;

/// [`READ_STATEMENT`]'s mode: the statement is judged as image policy's
/// `machine-config = refuse` judges it, so svctest shows a valid statement
/// ignored under it.
pub const READ_AS_REFUSE: u64 = 2;

/// [`READ_STATEMENT`]'s mode: the service fixture's mode `hang` is created in
/// the reader's place, as [`READ_FAULT`]'s mode is, and never ends of itself,
/// so the service thread making the read waits on that process, holding the
/// reader's locks, until the process is stopped or its deadline passes: svctest
/// shows [`END_SESSIONS`] answered meanwhile.
pub const READ_HANG: u64 = 3;

/// [`READ_STATEMENT`]: the statement was refused as a whole, logged.
pub const STATEMENT_REFUSED: u64 = 12;

/// [`STATEMENT_REFUSED`]'s cause: image policy admits no statement.
pub const REFUSED_POLICY: u64 = 1;
/// [`STATEMENT_REFUSED`]'s cause: procmgr refused the statement's index, or
/// none is at `/data/machine/config`.
pub const REFUSED_INDEX: u64 = 2;
/// [`STATEMENT_REFUSED`]'s cause: the index's `sequence` is below the one
/// sessiond recorded or one a session of this boot was started on, or the
/// record is damaged.
pub const REFUSED_SEQUENCE: u64 = 3;
/// [`STATEMENT_REFUSED`]'s cause: the reader crashed, exited other than 0,
/// was interrupted or destroyed (a stop by oomd included), or outlived its
/// deadline.
pub const REFUSED_READER: u64 = 4;
/// [`STATEMENT_REFUSED`]'s cause: the reader's records did not decode.
pub const REFUSED_RECORDS: u64 = 5;
/// [`STATEMENT_REFUSED`]'s cause: sessiond could not make the reader, its
/// node, its buffer or its rounds.
pub const REFUSED_UNMADE: u64 = 6;

/// The words of a [`READ_STATEMENT`] reply.
pub const READ_STATEMENT_REPLY_WORDS: usize = 4;

/// The name under which the configuration reader's named rounds give it a
/// copy of the verified-index handle of the statement it reads
/// (`procmgr_labels::VERIFIED_INDEX`).
pub const READER_INDEX_NAME: &str = "sessiond.statement";

/// The name under which the configuration reader's named rounds give it the
/// buffer it writes its records into: a Memory cap with map and write rights
/// on `sessiond_config::record::BUFFER_SIZE` bytes, charged to its node.
pub const READER_RECORDS_NAME: &str = "sessiond.records";

/// The code sessiond posts through `procmgr_labels::INTERRUPT` to the leader
/// of every session it hangs up: each session that holds owner storage when
/// vfsd reports `/data/owners` torn down, and any session whose view service
/// ends. The leader has its profile's `hangup_grace` before sessiond ends the
/// session; one that has not started when its session is hung up never starts,
/// and is destroyed at the same time. The ASCII of `hang`, below 2^32 as an interrupt code is.
pub const HANGUP_CODE: u64 = 0x6861_6e67;

/// The reply label of a handled request.
pub const SUCCESS: u64 = 0;
/// No interface registered on the request's badge holds the nonce: the
/// interface registers again.
pub const UNKNOWN_INTERFACE: u64 = 2;
/// [`OPEN_SESSION`]: memory is critical. The interface waits for the level
/// to change and asks again.
pub const MEMORY_CRITICAL: u64 = 3;
/// No interface or session slot is free to the request's badge.
pub const TABLE_FULL: u64 = 4;
/// A request's words or caps are out of protocol.
pub const INVALID_ARGUMENT: u64 = 5;
/// A step was not made. For [`OPEN_SESSION`], memmgr, procmgr, vfsd or the
/// session's view service refused it, and `data[0]` carries that server's
/// error, or 0 for a step of sessiond's own or a call that went unanswered.
/// For [`SESSION_STDIO`] and [`START_SESSION`], procmgr refused it, `data[0]`
/// carries procmgr's error, or 0 for a failed call, and the session is ended.
/// For [`RESOLVE_ENDPOINT`], no SEND was made, or the endpoint is not made at
/// present; the client may ask again.
pub const CREATE_FAILED: u64 = 6;
/// The key names no session of the interface that has not started, or one
/// that has been hung up.
pub const NO_SESSION: u64 = 7;
/// [`OPEN_SESSION`]: no profile of the name is bound to the interface and
/// starts on an open (logged).
pub const PROFILE_REFUSED: u64 = 9;
/// [`OPEN_SESSION`]: a profile the opened one `requires` has no session
/// started yet; the interface asks again after its retry wait.
pub const NOT_READY: u64 = 10;
/// [`OPEN_SESSION`]: the shutdown step has begun ([`END_SESSIONS`]); no
/// session opens until a [`RESUME_SESSIONS`], which pwrmgr sends when the
/// power-off or reset did not take effect, so an interface asks again after
/// its retry wait.
pub const SHUTTING_DOWN: u64 = 8;
/// [`OPEN_SESSION`]: the profile uses owner storage, no mount is at
/// `/data/owners` (vfsd's owners notice, docs/session-supervision.md
/// § Session end), and image policy names the interface no recovery console
/// to open in its place; or the mount was lost during the open. The interface
/// asks again after its retry wait, and the open is admitted once vfsd
/// reports the partition mounted again.
pub const OWNERS_ABSENT: u64 = 11;
/// [`OPEN_SESSION`], [`SESSION_STDIO`], [`START_SESSION`] and
/// [`READ_STATEMENT`]: the badge has a request of these in sessiond already,
/// or the places for such requests are taken or kept for the console
/// (services/sessiond/README.md § Service threads). sessiond did nothing for
/// the request, and the reply carries back every capability the request
/// delivered, in the order the request carried them. The value and the shape
/// are procmgr's for a request it refuses so, so the interface sends the
/// request again through [`crate::procmgr_busy::call`].
pub const BUSY: u64 = crate::procmgr_errors::BUSY;
/// [`RESOLVE_ENDPOINT`]: the endpoint's server profile is closed, its
/// restarts spent; no SEND on it is handed out again in this instance's life.
/// An endpoint of an open profile that sessiond could not make is
/// [`CREATE_FAILED`] instead, since the server's next restart makes it again.
pub const ENDPOINT_CLOSED: u64 = 13;

/// Resolve a server session's endpoint again, on the resolver a client
/// session's leader holds in its granted table under the endpoint's
/// `<profile>:<endpoint>` name, when the server's profile revokes its
/// endpoints at each restart (`endpoint_restart = revoke`). No word and no
/// cap; the reply carries one cap, a `SEND|GRANT` on the endpoint the server's
/// current session serves, badged with the client kind, the rights of the
/// session's `uses` entry and an identity drawn for the session after the
/// server's last restart, and revoked at the session's end and at the
/// server's next restart. [`NO_SESSION`] when the session has ended,
/// [`ENDPOINT_CLOSED`] when the server's profile is closed, and
/// [`CREATE_FAILED`] when the endpoint is not made at present or no SEND on it
/// was made.
pub const RESOLVE_ENDPOINT: u64 = 13;

/// The rights a resolver's client badge on the resolve endpoint may carry:
/// one for each `uses` entry a client session's profile may name, of which a
/// resolver sets the one of its entry's index.
pub const RESOLVER_RIGHTS: Rights = Rights::first::<8>();

/// The operations of sessiond's service endpoint, one for each label it
/// serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceOp
{
    /// [`REGISTER_INTERFACE`].
    Register,
    /// [`OPEN_SESSION`].
    Open,
    /// [`SESSION_STDIO`].
    Stdio,
    /// [`START_SESSION`].
    Start,
    /// [`HOLD_ROOTS`].
    HoldRoots,
    /// [`READ_STATEMENT`].
    ReadStatement,
}

/// The operations of sessiond's shutdown endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownOp
{
    /// [`END_SESSIONS`].
    End,
    /// [`RESUME_SESSIONS`].
    Resume,
}

/// The operations of sessiond's stop endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopOp
{
    /// [`stop_labels::STOP_CANDIDATE`].
    Stop,
    /// [`stop_labels::LIST_CANDIDATES`].
    List,
}

/// The operations of sessiond's resolve endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolveOp
{
    /// [`RESOLVE_ENDPOINT`].
    Resolve,
}

/// The row of a service or shutdown label: a client badge carrying `right`.
const fn client<O: Copy>(op: O, opcode: u64, right: Rights, words: u8, caps: Count) -> Row<O>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(right),
        words: Count::exactly(words),
        caps,
    }
}

const _: () = core::assert!(
    OPEN_WORDS_MAX == 10,
    "OPEN_SESSION's row admits 3 to OPEN_WORDS_MAX words"
);

/// The service endpoint's gate rows. [`SESSION_STDIO`] admits fewer than its
/// three caps, since the kernel delivers a request whose transfer failed after
/// the sender was committed with none (docs/ipc-design.md § Receive-Failure
/// Policy): the handler then refuses it with [`INVALID_ARGUMENT`] and ends the
/// session, as it does a request whose caps are of the wrong type.
const SERVICE_ROWS: [Row<ServiceOp>; 6] = [
    client(
        ServiceOp::Register,
        REGISTER_INTERFACE,
        OPERATOR_AUTHORITY,
        1,
        Count::exactly(1),
    ),
    Row {
        op: ServiceOp::Open,
        opcode: OPEN_SESSION,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(OPERATOR_AUTHORITY),
        words: Count::between(3, 10),
        caps: Count::exactly(1),
    },
    client(
        ServiceOp::Stdio,
        SESSION_STDIO,
        OPERATOR_AUTHORITY,
        4,
        Count::between(0, 3),
    ),
    client(
        ServiceOp::Start,
        START_SESSION,
        OPERATOR_AUTHORITY,
        2,
        Count::exactly(0),
    ),
    client(
        ServiceOp::HoldRoots,
        HOLD_ROOTS,
        OPERATOR_AUTHORITY,
        2,
        Count::exactly(0),
    ),
    client(
        ServiceOp::ReadStatement,
        READ_STATEMENT,
        OPERATOR_AUTHORITY,
        1,
        Count::exactly(0),
    ),
];

/// The table sessiond's service endpoint checks every request against.
pub const SERVICE_TABLE: Table<ServiceOp, BadgeLayout> = Table::new(&SERVICE_ROWS);

/// Every label the service endpoint serves.
pub const SERVICE_LABELS: [u64; 6] = [
    REGISTER_INTERFACE,
    OPEN_SESSION,
    SESSION_STDIO,
    START_SESSION,
    HOLD_ROOTS,
    READ_STATEMENT,
];

/// The shutdown endpoint's gate rows.
const SHUTDOWN_ROWS: [Row<ShutdownOp>; 2] = [
    client(
        ShutdownOp::End,
        END_SESSIONS,
        SHUTDOWN_AUTHORITY,
        0,
        Count::exactly(0),
    ),
    client(
        ShutdownOp::Resume,
        RESUME_SESSIONS,
        SHUTDOWN_AUTHORITY,
        0,
        Count::exactly(0),
    ),
];

/// The table sessiond's shutdown endpoint checks every request against.
pub const SHUTDOWN_TABLE: Table<ShutdownOp, BadgeLayout> = Table::new(&SHUTDOWN_ROWS);

/// Every label the shutdown endpoint serves.
pub const SHUTDOWN_LABELS: [u64; 2] = [END_SESSIONS, RESUME_SESSIONS];

/// The stop endpoint's gate rows: the stop protocol's, as every stop source
/// serves them.
const STOP_ROWS: [Row<StopOp>; 2] = stop_labels::rows(StopOp::Stop, StopOp::List);

/// The table sessiond's stop endpoint checks every request against.
pub const STOP_TABLE: Table<StopOp, BadgeLayout> = Table::new(&STOP_ROWS);

/// The resolve endpoint's gate row: a resolver's request, on the client badge
/// sessiond minted for the session's `uses` entry, whose one right the
/// handler reads as the entry's index; no word and no cap.
const RESOLVE_ROWS: [Row<ResolveOp>; 1] = [Row {
    op: ResolveOp::Resolve,
    opcode: RESOLVE_ENDPOINT,
    mask: WHOLE_LABEL,
    kind: Kind::CLIENT,
    rights: Need::Nothing,
    words: Count::exactly(0),
    caps: Count::exactly(0),
}];

/// The table sessiond's resolve endpoint checks every request against.
pub const RESOLVE_TABLE: Table<ResolveOp, BadgeLayout> = Table::new(&RESOLVE_ROWS);

/// Every label the resolve endpoint serves.
pub const RESOLVE_LABELS: [u64; 1] = [RESOLVE_ENDPOINT];

const _: () = core::assert!(
    RESOLVE_TABLE.serves_labels(&RESOLVE_LABELS),
    "RESOLVE_ENDPOINT has no row on sessiond's resolve endpoint, or a row no label"
);

const _: () = core::assert!(
    SERVICE_TABLE.serves_labels(&SERVICE_LABELS),
    "a sessiond service label has no row, or a row no label"
);

const _: () = core::assert!(
    SHUTDOWN_TABLE.serves_labels(&SHUTDOWN_LABELS),
    "a sessiond shutdown label has no row, or a row no label"
);

const _: () = core::assert!(
    STOP_TABLE.serves_labels(&stop_labels::LABELS),
    "a stop label has no row on sessiond's stop endpoint, or a row no label"
);

/// Whether no label of `labels` is a stop label.
const fn avoid_stop_labels(labels: &[u64]) -> bool
{
    let mut rest = labels;
    while let Some((&label, tail)) = rest.split_first()
    {
        if label == stop_labels::STOP_CANDIDATE || label == stop_labels::LIST_CANDIDATES
        {
            return false;
        }
        rest = tail;
    }
    true
}

const _: () =
    core::assert!(avoid_stop_labels(&SERVICE_LABELS) && avoid_stop_labels(&SHUTDOWN_LABELS));

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::badge::Badge;
    use crate::gate::Refusal;
    use crate::svcmgr_labels::NAME_MAX;

    /// A client badge carrying `rights`.
    fn client(rights: Rights) -> u64
    {
        Badge::new(Kind::CLIENT, rights, 1).unwrap().raw()
    }

    /// Each of `shapes`, a label, its right and a request's word and cap
    /// counts, is admitted by `table` on a client badge carrying the right, and
    /// refused on one carrying every other right of `every`, on the un-badged
    /// 0 and on the stop kind.
    fn admits_on_its_right_alone<O: Copy + PartialEq + core::fmt::Debug>(
        table: &Table<O, BadgeLayout>,
        every: Rights,
        shapes: &[(u64, Rights, usize, usize)],
    )
    {
        for &(label, right, words, caps) in shapes
        {
            for rights in [right, every]
            {
                assert!(
                    table.admit(label, client(rights), words, caps).is_ok(),
                    "label {label}"
                );
            }
            let other = Rights::from_raw(every.raw() & !right.raw()).unwrap();
            for (badge, refusal) in [
                (client(other), Refusal::MissingRight),
                (0, Refusal::MissingRight),
                (stop_labels::STOP_BADGE, Refusal::WrongKind),
            ]
            {
                assert_eq!(
                    table.admit(label, badge, words, caps).map(|_| ()),
                    Err(refusal),
                    "label {label}"
                );
            }
        }
    }

    // Defect caught: a row that serves a service label without its right, on
    // the stop kind or on the un-badged 0, or one right standing for another,
    // so a holder of one SEND reaches another's operations; or a shutdown label
    // served on an operator's badge.
    #[test]
    fn each_label_is_admitted_on_its_right_alone()
    {
        let every = CLIENT_RIGHTS.union(SHUTDOWN_AUTHORITY);
        admits_on_its_right_alone(
            &SHUTDOWN_TABLE,
            every,
            &[
                (END_SESSIONS, SHUTDOWN_AUTHORITY, 0, 0),
                (RESUME_SESSIONS, SHUTDOWN_AUTHORITY, 0, 0),
            ],
        );
        let shapes = [
            (REGISTER_INTERFACE, OPERATOR_AUTHORITY, 1, 1),
            (OPEN_SESSION, OPERATOR_AUTHORITY, 3, 1),
            (SESSION_STDIO, OPERATOR_AUTHORITY, 4, 3),
            (START_SESSION, OPERATOR_AUTHORITY, 2, 0),
            (HOLD_ROOTS, OPERATOR_AUTHORITY, 2, 0),
            (READ_STATEMENT, OPERATOR_AUTHORITY, 1, 0),
        ];
        admits_on_its_right_alone(&SERVICE_TABLE, every, &shapes);
        // The console right alone opens nothing.
        assert_eq!(
            SERVICE_TABLE.admit(REGISTER_INTERFACE, client(CONSOLE_AUTHORITY), 1, 1),
            Err(Refusal::MissingRight)
        );
    }

    // Defect caught: an interface of two kinds, or of none, given an id, so
    // image policy's binding of one kind opens the profiles of another.
    #[test]
    fn an_interface_has_the_id_of_its_one_interface_right()
    {
        let with = |rights: Rights| interface_id(OPERATOR_AUTHORITY.union(rights));
        assert_eq!(with(CONSOLE_AUTHORITY), Some(CONSOLE_INTERFACE));
        assert_eq!(with(REMOTE_AUTHORITY), Some(REMOTE_INTERFACE));
        assert_eq!(with(CONSOLE_AUTHORITY.union(REMOTE_AUTHORITY)), None);
        assert_eq!(with(Rights::from_raw(0).unwrap()), None);
        assert_eq!(interface_id(SHUTDOWN_AUTHORITY), None);
    }

    // Defect caught: an open whose name block is read past its words, at
    // another length, or with stray bytes, so a profile is opened under a
    // name the interface did not send; or a row admitting an open with no
    // name or a name past NAME_MAX.
    #[test]
    fn an_open_carries_exactly_the_profile_name_it_packs()
    {
        let (words, count) = pack_open(7, b"console").unwrap();
        assert_eq!(count, 3);
        let (nonce, name, len) = unpack_open(&words[..count]).unwrap();
        assert_eq!((nonce, &name[..len]), (7, &b"console"[..]));
        assert_eq!(unpack_open(&words[..=count]), None, "a word too many");
        assert_eq!(unpack_open(&words[..count - 1]), None, "a word missing");
        let mut dirty = words;
        dirty[2] |= 0xff << 56;
        assert_eq!(unpack_open(&dirty[..count]), None, "a padding byte set");
        let mut empty = words;
        empty[1] = 0;
        assert_eq!(unpack_open(&empty[..2]), None, "an empty name");
        let long = [b'a'; NAME_MAX];
        let (words, count) = pack_open(1, &long).unwrap();
        assert_eq!(count, OPEN_WORDS_MAX);
        assert_eq!(unpack_open(&words).map(|(_, _, len)| len), Some(NAME_MAX));
        assert_eq!(pack_open(1, &[b'a'; NAME_MAX + 1]), None);
        assert_eq!(pack_open(1, b""), None);
        let operator = client(OPERATOR_AUTHORITY);
        for words in 3..=OPEN_WORDS_MAX
        {
            assert_eq!(
                SERVICE_TABLE
                    .admit(OPEN_SESSION, operator, words, 1)
                    .map(|_| ()),
                Ok(())
            );
        }
        for words in [2, OPEN_WORDS_MAX + 1]
        {
            assert_eq!(
                SERVICE_TABLE.admit(OPEN_SESSION, operator, words, 1),
                Err(Refusal::WordCount)
            );
        }
    }

    // Defect caught: one endpoint serving another's labels, so a holder of
    // the operator SEND reaches the thread that must answer oomd's stops or
    // the one that must answer pwrmgr, or a shutdown waits behind the service
    // endpoint's callers again.
    #[test]
    fn each_endpoint_refuses_the_others_labels_by_the_gate()
    {
        let stopper = stop_labels::STOP_BADGE;
        let every = client(CLIENT_RIGHTS.union(SHUTDOWN_AUTHORITY));
        for label in SHUTDOWN_LABELS
        {
            assert_eq!(
                SERVICE_TABLE.admit(label, every, 0, 0),
                Err(Refusal::UnknownLabel)
            );
            assert_eq!(
                STOP_TABLE.admit(label, stopper, 0, 0),
                Err(Refusal::UnknownLabel)
            );
        }
        for label in SERVICE_LABELS.iter().chain(&stop_labels::LABELS)
        {
            assert_eq!(
                SHUTDOWN_TABLE.admit(*label, every, 1, 1),
                Err(Refusal::UnknownLabel)
            );
        }
        for label in stop_labels::LABELS
        {
            assert!(
                STOP_TABLE.admit(label, stopper, 1, 0).is_ok(),
                "label {label}"
            );
            assert_eq!(
                STOP_TABLE.admit(label, client(CLIENT_RIGHTS), 1, 0),
                Err(Refusal::WrongKind)
            );
            assert_eq!(
                SERVICE_TABLE.admit(label, stopper, 1, 0),
                Err(Refusal::UnknownLabel)
            );
        }
        for label in SERVICE_LABELS
        {
            assert_eq!(
                STOP_TABLE.admit(label, client(CLIENT_RIGHTS), 1, 1),
                Err(Refusal::UnknownLabel)
            );
            assert_eq!(
                STOP_TABLE.admit(label, stopper, 0, 0),
                Err(Refusal::UnknownLabel)
            );
        }
    }
}

#[cfg(kani)]
mod proofs
{
    //! [`unpack_open`] on every request of up to one word past
    //! [`OPEN_WORDS_MAX`], through `property::sessiond::open_holds`.

    use super::OPEN_WORDS_MAX;
    use crate::property;

    /// An open's words of any count up to one past [`OPEN_WORDS_MAX`], any
    /// length word and any name bytes, are read as the label states or
    /// refused, and a read open packs back to its words. The longest loop is
    /// the walk of the name's words or of a word's 8 bytes, so an unwind
    /// bound of `OPEN_WORDS_MAX + 1` covers it.
    #[kani::proof]
    #[kani::unwind(12)]
    fn every_open_is_read_exactly()
    {
        const _: () = assert!(OPEN_WORDS_MAX + 1 == 11);
        let words: [u64; OPEN_WORDS_MAX + 1] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::sessiond::open_holds(&words[..count]);
    }

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the service table's first check that fails, its badge
    /// decoded at its bits, its capabilities deleted when it is refused, and
    /// its reply the refusal's. The longest loop is the byte compare of the
    /// admitted request's 6 data words with the message's, 48 bytes, so an
    /// unwind bound of 50 covers it, the search of the table's rows and the
    /// walks of the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_service_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::SERVICE_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// As [`every_service_request_is_decided_by_the_first_failing_check`],
    /// over the shutdown table.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_shutdown_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::SHUTDOWN_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// As [`every_service_request_is_decided_by_the_first_failing_check`],
    /// over the stop table.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_stop_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::STOP_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// As [`every_service_request_is_decided_by_the_first_failing_check`],
    /// over the resolve table.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_resolve_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::RESOLVE_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }
}
